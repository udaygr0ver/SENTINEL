from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import math
import os
import re
import struct
from typing import Any

from src.schema import ForensicArtifact, utc_now_iso

_MAX_BINARY_READ_BYTES = 16 * 1024 * 1024

_SUSPICIOUS_PE_APIS = (
    "VirtualAllocEx",
    "VirtualAlloc",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookEx",
    "URLDownloadToFile",
    "ShellExecute",
    "WinExec",
    "IsDebuggerPresent",
    "OpenProcess",
    "RegSetValueEx",
    "CryptEncrypt",
    "CryptDecrypt",
)

_SUSPICIOUS_UNIX_TOKENS = (
    "ptrace",
    "LD_PRELOAD",
    "/dev/tcp/",
    "mprotect",
    "execve",
    "/tmp/.",
    "/dev/shm/",
    "chmod +x",
    "curl http",
    "wget http",
)

_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-_:/?=&%+#]{6,120}")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

_PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
}

_ELF_MACHINES = {
    0x03: "x86",
    0x3E: "x86_64",
    0x28: "ARM",
    0xB7: "ARM64",
    0xF3: "RISC-V",
}

_ELF_TYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}


def _bytes_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return isinstance(ip_obj, ipaddress.IPv4Address) and not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
        )
    except ValueError:
        return False


def _extract_strings(data: bytes, min_len: int = 5) -> list[str]:
    ascii_hits = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{%d,160}" % min_len, data)]
    utf16_raw = re.findall(rb"(?:[ -~]\x00){%d,160}" % min_len, data)
    utf16_hits = [m.decode("utf-16le", errors="ignore") for m in utf16_raw]
    return ascii_hits + utf16_hits


def _parse_pe_metadata(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None

    coff_off = e_lfanew + 4
    machine, num_sections, ts_epoch, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    signed = False
    is_64 = False
    if opt_off + 2 <= len(data):
        magic = struct.unpack_from("<H", data, opt_off)[0]
        is_64 = magic == 0x20B
        sec_dd_off = opt_off + (144 if is_64 else 128)
        if sec_dd_off + 8 <= opt_off + opt_size <= len(data):
            cert_rva, cert_size = struct.unpack_from("<II", data, sec_dd_off)
            signed = cert_rva > 0 and cert_size > 0

    sec_table_off = opt_off + opt_size
    packed_sections: list[str] = []
    max_sec_entropy = 0.0
    for idx in range(min(num_sections, 32)):
        s_off = sec_table_off + idx * 40
        if s_off + 40 > len(data):
            break
        raw_name = data[s_off : s_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        raw_size, raw_ptr = struct.unpack_from("<II", data, s_off + 16)
        sec_bytes = data[raw_ptr : raw_ptr + min(raw_size, 2 * 1024 * 1024)] if raw_ptr < len(data) else b""
        ent = _bytes_entropy(sec_bytes)
        max_sec_entropy = max(max_sec_entropy, ent)
        if ent >= 7.0 or "upx" in raw_name.lower():
            packed_sections.append(f"{raw_name or 'sec'}({ent:.2f})")

    try:
        compile_ts = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_epoch else "epoch-0"
    except (OverflowError, OSError, ValueError):
        compile_ts = f"raw-{ts_epoch}"

    is_dll = bool(characteristics & 0x2000)
    return {
        "kind": "BINARY_PE",
        "arch": _PE_MACHINES.get(machine, hex(machine)),
        "subtype": "DLL" if is_dll else "EXE/PE32+" if is_64 else "EXE/PE32",
        "sections": num_sections,
        "compile_time": compile_ts,
        "authenticode_signed": signed,
        "packed_sections": packed_sections,
        "max_section_entropy": round(max_sec_entropy, 2),
    }


def _parse_elf_metadata(data: bytes) -> dict[str, Any] | None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    elf_class = data[4]
    endian = "<" if data[5] == 1 else ">" if data[5] == 2 else None
    if endian is None:
        return None
    e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
    e_shnum = 0
    if elf_class == 1 and len(data) >= 52:
        e_shnum = struct.unpack_from(f"{endian}H", data, 48)[0]
    elif elf_class == 2 and len(data) >= 64:
        e_shnum = struct.unpack_from(f"{endian}H", data, 60)[0]
    return {
        "kind": "BINARY_ELF",
        "arch": _ELF_MACHINES.get(e_machine, hex(e_machine)),
        "subtype": f"ELF{64 if elf_class == 2 else 32}/{_ELF_TYPES.get(e_type, hex(e_type))}",
        "sections": e_shnum,
        "stripped": e_shnum == 0,
    }


def _parse_macho_metadata(data: bytes) -> dict[str, Any] | None:
    if len(data) < 28:
        return None
    magic_be, magic_le = struct.unpack_from(">II", data, 0)[0], struct.unpack_from("<I", data, 0)[0]
    if magic_le in (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE):
        endian = "<" if magic_le in (0xFEEDFACE, 0xFEEDFACF) else ">"
        cputype, _, filetype, ncmds = struct.unpack_from(f"{endian}IIII", data, 4)
        is_64 = magic_le in (0xFEEDFACF, 0xCFFAEDFE)
        return {"kind": "BINARY_MACHO", "arch": hex(cputype & 0xFFFFFF), "subtype": f"Mach-O{'64' if is_64 else '32'} type={filetype}", "sections": ncmds}
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", data, 4)[0]
        return {"kind": "BINARY_MACHO", "arch": "universal", "subtype": f"FAT({nfat} arch)", "sections": nfat}
    return None


def parse_binary_artifact(file_path: str) -> list[ForensicArtifact]:
    """Static triage parser for PE, ELF, and Mach-O binaries (hashes, entropy, imports, C2 strings)."""
    if not os.path.isfile(file_path):
        return []
    try:
        with open(file_path, "rb") as fh:
            data = fh.read(_MAX_BINARY_READ_BYTES)
    except OSError:
        return []
    if not data:
        return []

    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    whole_entropy = round(_bytes_entropy(data), 2)
    fname = os.path.basename(file_path)

    meta = _parse_pe_metadata(data) or _parse_elf_metadata(data) or _parse_macho_metadata(data)
    strings = _extract_strings(data)
    joined_strings = "\n".join(strings[:3000])

    susp_hits = [tok for tok in (_SUSPICIOUS_PE_APIS if (meta and meta["kind"] == "BINARY_PE") else _SUSPICIOUS_PE_APIS + _SUSPICIOUS_UNIX_TOKENS) if tok in joined_strings]
    urls = sorted(set(_URL_RE.findall(joined_strings)))[:10]
    ips = sorted({ip for ip in _IPV4_RE.findall(joined_strings) if _is_public_ipv4(ip)})[:10]

    kind = meta["kind"] if meta else "BINARY_TRIAGE"
    summary_parts = [
        f"File={fname}",
        f"Size={len(data)}B",
        f"SHA256={sha256}",
        f"MD5={md5}",
        f"Entropy={whole_entropy}",
    ]
    if meta:
        summary_parts.extend([f"Format={meta['subtype']}", f"Arch={meta['arch']}", f"Sections={meta.get('sections', 0)}"])
        if meta["kind"] == "BINARY_PE":
            summary_parts.append(f"CompileTime={meta['compile_time']}")
            summary_parts.append(f"Signed={meta['authenticode_signed']}")
            if meta["packed_sections"]:
                summary_parts.append(f"HighEntropySections={','.join(meta['packed_sections'])}")
        elif meta.get("stripped"):
            summary_parts.append("Stripped=True")
    if susp_hits:
        summary_parts.append(f"SuspiciousAPIs={','.join(susp_hits[:8])}")
    if urls:
        summary_parts.append(f"EmbeddedURLs={','.join(urls[:4])}")
    if ips:
        summary_parts.append(f"EmbeddedIPs={','.join(ips[:4])}")

    packed_or_high_ent = whole_entropy >= 7.1 or bool(meta and meta.get("packed_sections"))
    is_suspicious = packed_or_high_ent or len(susp_hits) >= 2 or bool(urls) or bool(ips)
    primary_ioc = (urls[0] if urls else ips[0] if ips else sha256) if is_suspicious else None

    artifacts = [
        ForensicArtifact(
            timestamp=utc_now_iso(),
            source_type=kind,
            host=fname,
            user="BINARY_TRIAGE",
            details=" | ".join(summary_parts),
            ioc_detected=primary_ioc,
        )
    ]
    for net_ioc in (urls[:3] + ips[:3]):
        if net_ioc != primary_ioc:
            artifacts.append(
                ForensicArtifact(
                    timestamp=utc_now_iso(),
                    source_type="BINARY_STRINGS",
                    host=fname,
                    user="BINARY_TRIAGE",
                    details=f"Extracted embedded network indicator from {fname}: {net_ioc} (SHA256={sha256[:16]}...)",
                    ioc_detected=net_ioc,
                )
            )
    return artifacts
