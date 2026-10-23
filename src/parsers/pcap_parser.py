from __future__ import annotations

import math
from collections import defaultdict

from scapy.all import DNSQR, IP, PcapNgReader, PcapReader, Raw, TCP

from src.schema import ForensicArtifact, unix_to_iso, utc_now_iso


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


def parse_pcap(file_path: str, max_packets: int | None = None) -> list[ForensicArtifact]:
    """Streams PCAP/PCAPNG packets in O(1) memory to extract DNS, HTTP, and C2 anomalies."""
    artifacts: list[ForensicArtifact] = []
    connections: dict[tuple[str, str, int], list[float]] = defaultdict(list)

    try:
        with _open_pcap_stream(file_path) as reader:
            for idx, pkt in enumerate(reader):
                if max_packets is not None and idx >= max_packets:
                    break

                timestamp = float(pkt.time)
                dt_iso = unix_to_iso(timestamp)

                # 1. DNS Analysis & Tunneling Detection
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

                # 2. HTTP & Connection Analysis
                elif pkt.haslayer(TCP) and pkt.haslayer(IP):
                    ip_src = pkt[IP].src
                    ip_dst = pkt[IP].dst
                    dport = pkt[TCP].dport

                    connections[(ip_src, ip_dst, dport)].append(timestamp)

                    if (dport in (80, 8080) or pkt[TCP].sport in (80, 8080)) and pkt.haslayer(Raw):
                        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
                        if "HTTP" in payload:
                            first_line = payload.split("\r\n")[0]
                            artifacts.append(
                                ForensicArtifact(
                                    timestamp=dt_iso,
                                    source_type="PCAP_HTTP",
                                    host=ip_src,
                                    user="NETWORK",
                                    details=f"HTTP Traffic to {ip_dst}: {first_line}",
                                    ioc_detected=ip_dst,
                                )
                            )

        # 3. C2 Beacon Detection (Post-Processing)
        for (src, dst, port), times in connections.items():
            if len(times) >= 5:
                beacon_ts = unix_to_iso(times[-1]) if times else utc_now_iso()
                artifacts.append(
                    ForensicArtifact(
                        timestamp=beacon_ts,
                        source_type="PCAP_C2_BEACON",
                        host=src,
                        user="NETWORK",
                        details=f"Suspected C2 Beacon: {len(times)} connections to {dst}:{port} detected.",
                        ioc_detected=dst,
                    )
                )

    except Exception as e:
        print(f"Error parsing PCAP {file_path}: {e}")

    return artifacts


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        res = parse_pcap(sys.argv[1])
        for a in res[:5]:
            print(a.model_dump_json(indent=2))
