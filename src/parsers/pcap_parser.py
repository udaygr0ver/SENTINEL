from __future__ import annotations

import hashlib
import math
import statistics
import struct
from collections import defaultdict

from scapy.all import DNSQR, IP, PcapNgReader, PcapReader, Raw, TCP

from src.schema import ForensicArtifact, unix_to_iso, utc_now_iso

_LATERAL_PORTS = {
    445: "SMB",
    3389: "RDP",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}
_GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


def shannon_entropy(data: str) -> float:
    """Calculates the Shannon entropy of a string to detect randomized/encrypted payloads."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for x in set(data):
        p_x = float(data.count(x)) / length
        entropy += -p_x * math.log(p_x, 2)
    return entropy


def _open_pcap_stream(file_path: str):
    """Open a PCAP or PCAPNG capture as a memory-bounded streaming iterator."""
    if file_path.lower().endswith(".pcapng"):
        return PcapNgReader(file_path)
    return PcapReader(file_path)


def _extract_tls_client_hello(raw_bytes: bytes) -> tuple[str | None, str | None]:
    """Parse raw TLS ClientHello bytes to extract Server Name Indication (SNI) and JA3 hash."""
    if len(raw_bytes) < 43 or raw_bytes[0] != 0x16 or raw_bytes[5] != 0x01:
        return None, None
    try:
        client_ver = struct.unpack("!H", raw_bytes[9:11])[0]
        pos = 43  # Skip record(5)+hs_hdr(4)+ver(2)+random(32)
        if pos >= len(raw_bytes):
            return None, None
        sess_len = raw_bytes[pos]
        pos += 1 + sess_len
        if pos + 2 > len(raw_bytes):
            return None, None
        cs_len = struct.unpack("!H", raw_bytes[pos : pos + 2])[0]
        pos += 2
        ciphers = [
            str(c)
            for c in (struct.unpack("!H", raw_bytes[i : i + 2])[0] for i in range(pos, min(pos + cs_len, len(raw_bytes) - 1), 2))
            if c not in _GREASE_VALUES
        ]
        pos += cs_len
        if pos >= len(raw_bytes):
            return None, None
        comp_len = raw_bytes[pos]
        pos += 1 + comp_len

        exts: list[str] = []
        curves: list[str] = []
        pt_fmts: list[str] = []
        sni: str | None = None

        if pos + 2 <= len(raw_bytes):
            ext_total = struct.unpack("!H", raw_bytes[pos : pos + 2])[0]
            pos += 2
            end_ext = min(pos + ext_total, len(raw_bytes))
            while pos + 4 <= end_ext:
                etype, elen = struct.unpack("!HH", raw_bytes[pos : pos + 4])
                pos += 4
                edata = raw_bytes[pos : min(pos + elen, end_ext)]
                pos += elen
                if etype not in _GREASE_VALUES:
                    exts.append(str(etype))
                if etype == 0 and len(edata) >= 5:  # SNI
                    sname_len = struct.unpack("!H", edata[3:5])[0]
                    if len(edata) >= 5 + sname_len:
                        cand = edata[5 : 5 + sname_len].decode("utf-8", errors="ignore").strip()
                        if cand:
                            sni = cand
                elif etype == 10 and len(edata) >= 4:  # supported_groups
                    glist_len = struct.unpack("!H", edata[0:2])[0]
                    for i in range(2, min(2 + glist_len, len(edata) - 1), 2):
                        g = struct.unpack("!H", edata[i : i + 2])[0]
                        if g not in _GREASE_VALUES:
                            curves.append(str(g))
                elif etype == 11 and len(edata) >= 2:  # ec_point_formats
                    plen = edata[0]
                    for i in range(1, min(1 + plen, len(edata))):
                        pt_fmts.append(str(edata[i]))

        ja3_raw = f"{client_ver},{'-'.join(ciphers)},{'-'.join(exts)},{'-'.join(curves)},{'-'.join(pt_fmts)}"
        ja3_hash = hashlib.md5(ja3_raw.encode("ascii")).hexdigest()
        return sni, ja3_hash
    except Exception:
        return None, None


def _extract_tls_server_hello(raw_bytes: bytes) -> str | None:
    """Parse raw TLS ServerHello bytes to compute the JA3S server fingerprint hash."""
    if len(raw_bytes) < 44 or raw_bytes[0] != 0x16 or raw_bytes[5] != 0x02:
        return None
    try:
        server_ver = struct.unpack("!H", raw_bytes[9:11])[0]
        pos = 43
        if pos >= len(raw_bytes):
            return None
        sess_len = raw_bytes[pos]
        pos += 1 + sess_len
        if pos + 3 > len(raw_bytes):
            return None
        cipher = struct.unpack("!H", raw_bytes[pos : pos + 2])[0]
        pos += 3  # cipher(2) + compression(1)
        exts: list[str] = []
        if pos + 2 <= len(raw_bytes):
            ext_total = struct.unpack("!H", raw_bytes[pos : pos + 2])[0]
            pos += 2
            end_ext = min(pos + ext_total, len(raw_bytes))
            while pos + 4 <= end_ext:
                etype, elen = struct.unpack("!HH", raw_bytes[pos : pos + 4])
                pos += 4 + elen
                if etype not in _GREASE_VALUES:
                    exts.append(str(etype))
        ja3s_raw = f"{server_ver},{cipher},{'-'.join(exts)}"
        return hashlib.md5(ja3s_raw.encode("ascii")).hexdigest()
    except Exception:
        return None


def _detect_http_payload_drop(raw_load: bytes) -> tuple[str, str] | None:
    """Detect cleartext PE/ELF executables or encoded PowerShell scripts in HTTP payloads."""
    body = raw_load
    if b"\r\n\r\n" in raw_load:
        _, body = raw_load.split(b"\r\n\r\n", 1)
    if len(body) < 12:
        return None
    sha256 = hashlib.sha256(body).hexdigest()
    if body.startswith(b"MZ") and b"PE\x00\x00" in body[:512]:
        return "PE_EXECUTABLE", sha256
    if body.startswith(b"\x7fELF"):
        return "ELF_BINARY", sha256
    lower = body[:2048].lower()
    if any(tok in lower for tok in (b"downloadstring", b"frombase64string", b"invoke-expression", b"powershell -enc")):
        return "POWERSHELL_SCRIPT", sha256
    return None


def parse_pcap(file_path: str, max_packets: int | None = None) -> list[ForensicArtifact]:
    """Streams PCAP/PCAPNG packets in O(1) memory for DNS tunneling, HTTP, TLS SNI/JA3, lateral ports, and C2 beacons."""
    artifacts: list[ForensicArtifact] = []
    connections: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    lateral_seen: set[tuple[str, str, int]] = set()

    try:
        with _open_pcap_stream(file_path) as reader:
            for idx, pkt in enumerate(reader):
                if max_packets is not None and idx >= max_packets:
                    break

                timestamp = float(pkt.time)
                dt_iso = unix_to_iso(timestamp)

                if pkt.haslayer(DNSQR):
                    raw_qname = pkt[DNSQR].qname
                    qname = raw_qname.decode("utf-8", errors="ignore").strip(".") if raw_qname else ""
                    ip_src = pkt[IP].src if pkt.haslayer(IP) else "UNKNOWN"
                    entropy = shannon_entropy(qname)
                    is_tunnel = entropy > 4.5 or len(qname) > 60

                    source_type = "PCAP_DNS_TUNNEL" if is_tunnel else "PCAP_DNS"
                    details = f"DNS Query: {qname}"
                    if is_tunnel:
                        details += f" [ANOMALY DETECTED: High Entropy ({entropy:.2f}) / Length]"

                    artifacts.append(
                        ForensicArtifact(
                            timestamp=dt_iso,
                            source_type=source_type,
                            host=ip_src,
                            user="NETWORK",
                            details=details,
                            ioc_detected=qname,
                        )
                    )

                elif pkt.haslayer(TCP) and pkt.haslayer(IP):
                    ip_src = pkt[IP].src
                    ip_dst = pkt[IP].dst
                    dport = int(pkt[TCP].dport)
                    sport = int(pkt[TCP].sport)

                    connections[(ip_src, ip_dst, dport)].append(timestamp)

                    if dport in _LATERAL_PORTS and (ip_src, ip_dst, dport) not in lateral_seen:
                        lateral_seen.add((ip_src, ip_dst, dport))
                        artifacts.append(
                            ForensicArtifact(
                                timestamp=dt_iso,
                                source_type="PCAP_LATERAL",
                                host=ip_src,
                                user="NETWORK",
                                details=f"Lateral Movement Protocol ({_LATERAL_PORTS[dport]}) {ip_src} -> {ip_dst}:{dport} (MITRE: T1021)",
                                ioc_detected=ip_dst,
                            )
                        )

                    if pkt.haslayer(Raw):
                        raw_load = bytes(pkt[Raw].load)
                        if dport in (80, 8080) or sport in (80, 8080):
                            drop_hit = _detect_http_payload_drop(raw_load)
                            if drop_hit:
                                kind_lbl, payload_sha256 = drop_hit
                                artifacts.append(
                                    ForensicArtifact(
                                        timestamp=dt_iso,
                                        source_type="PCAP_PAYLOAD_DROP",
                                        host=ip_dst if sport in (80, 8080) else ip_src,
                                        user="NETWORK",
                                        details=f"HTTP Payload Drop Detected ({kind_lbl}) {ip_src}:{sport} -> {ip_dst}:{dport} | SHA256={payload_sha256}",
                                        ioc_detected=payload_sha256,
                                    )
                                )
                            payload = raw_load.decode("utf-8", errors="ignore")
                            if "HTTP" in payload:
                                first_line = payload.split("\r\n")[0]
                                body_part = ""
                                if first_line.startswith("POST ") and "\r\n\r\n" in payload:
                                    body_part = f" | Body: {payload.split(chr(13)+chr(10)+chr(13)+chr(10), 1)[1][:120]}"
                                artifacts.append(
                                    ForensicArtifact(
                                        timestamp=dt_iso,
                                        source_type="PCAP_HTTP",
                                        host=ip_src,
                                        user="NETWORK",
                                        details=f"HTTP Traffic to {ip_dst}: {first_line}{body_part}",
                                        ioc_detected=ip_dst,
                                    )
                                )
                        elif dport in (443, 8443):
                            sni, ja3 = _extract_tls_client_hello(raw_load)
                            if sni or ja3:
                                artifacts.append(
                                    ForensicArtifact(
                                        timestamp=dt_iso,
                                        source_type="PCAP_TLS_SNI",
                                        host=ip_src,
                                        user="NETWORK",
                                        details=f"TLS ClientHello -> {ip_dst}:{dport} | SNI: {sni or 'N/A'} | JA3: {ja3 or 'N/A'}",
                                        ioc_detected=sni or ip_dst,
                                    )
                                )
                        elif sport in (443, 8443):
                            ja3s = _extract_tls_server_hello(raw_load)
                            if ja3s:
                                artifacts.append(
                                    ForensicArtifact(
                                        timestamp=dt_iso,
                                        source_type="PCAP_TLS_JA3S",
                                        host=ip_src,
                                        user="NETWORK",
                                        details=f"TLS ServerHello {ip_src}:{sport} -> {ip_dst} | JA3S: {ja3s}",
                                        ioc_detected=ip_src,
                                    )
                                )

        for (src, dst, port), times in connections.items():
            if len(times) >= 5:
                sorted_t = sorted(times)
                deltas = [sorted_t[i + 1] - sorted_t[i] for i in range(len(sorted_t) - 1)]
                jitter_std = round(statistics.pstdev(deltas), 2) if len(deltas) >= 2 else 0.0
                avg_dt = statistics.mean(deltas) if deltas else 0.0
                periodic = jitter_std <= max(1.0, avg_dt * 0.25)
                beacon_ts = unix_to_iso(sorted_t[-1]) if sorted_t else utc_now_iso()
                artifacts.append(
                    ForensicArtifact(
                        timestamp=beacon_ts,
                        source_type="PCAP_C2_BEACON",
                        host=src,
                        user="NETWORK",
                        details=(
                            f"Suspected C2 Beacon: {len(times)} connections to {dst}:{port} detected "
                            f"[avg_interval={avg_dt:.2f}s, jitter_std={jitter_std:.2f}s, periodic={periodic}]."
                        ),
                        ioc_detected=dst,
                    )
                )

    except Exception as e:
        print(f"Error parsing PCAP {file_path}: {e}")

    return artifacts
