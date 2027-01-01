from __future__ import annotations

import base64
import re
import uuid
import xml.etree.ElementTree as ET
from typing import Any

import requests

from src.collectors.host_scraper import (
    parse_persistence_text,
    parse_windows_netstat_output,
    parse_windows_ps_json,
    parse_windows_wevtutil_output,
)
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_HOST_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")

_NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "rsp": "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
    "w": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
}


def _escape_xml(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _wsman_envelope(url: str, action: str, body_xml: str, shell_id: str | None = None) -> str:
    selector = (
        f'<w:SelectorSet><w:Selector Name="ShellId">{_escape_xml(shell_id)}</w:Selector></w:SelectorSet>'
        if shell_id
        else ""
    )
    msg_id = f"uuid:{uuid.uuid4()}"
    return f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>{_escape_xml(url)}</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">{_escape_xml(action)}</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>{msg_id}</a:MessageID>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
    {selector}
  </s:Header>
  <s:Body>{body_xml}</s:Body>
</s:Envelope>"""


def _winrm_post(url: str, envelope: str, auth: tuple[str, str], verify_ssl: bool, timeout: int) -> ET.Element:
    resp = requests.post(
        url,
        data=envelope.encode("utf-8"),
        headers={"Content-Type": "application/soap+xml;charset=UTF-8"},
        auth=auth,
        verify=verify_ssl,
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"WinRM HTTP error ({resp.status_code}): {resp.text[:300]}")
    return ET.fromstring(resp.text)


def _run_winrm_cmd(url: str, shell_id: str, command: str, auth: tuple[str, str], verify_ssl: bool, timeout: int) -> tuple[str, str]:
    cmd_env = _wsman_envelope(
        url,
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
        f'<rsp:CommandLine><rsp:Command>{_escape_xml(command)}</rsp:Command></rsp:CommandLine>',
        shell_id=shell_id,
    )
    cmd_root = _winrm_post(url, cmd_env, auth, verify_ssl, timeout)
    cmd_id_el = cmd_root.find(".//rsp:CommandId", _NS)
    if cmd_id_el is None or not cmd_id_el.text:
        raise RuntimeError("WinRM response missing CommandId.")
    cmd_id = cmd_id_el.text.strip()

    recv_env = _wsman_envelope(
        url,
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive",
        f'<rsp:Receive><rsp:DesiredStream CommandId="{_escape_xml(cmd_id)}">stdout stderr</rsp:DesiredStream></rsp:Receive>',
        shell_id=shell_id,
    )
    recv_root = _winrm_post(url, recv_env, auth, verify_ssl, timeout)

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    for stream_el in recv_root.findall(".//rsp:Stream", _NS):
        name = stream_el.attrib.get("Name", "")
        if stream_el.text:
            decoded = base64.b64decode(stream_el.text.strip())
            if name == "stdout":
                stdout_chunks.append(decoded)
            elif name == "stderr":
                stderr_chunks.append(decoded)
    return (
        b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        b"".join(stderr_chunks).decode("utf-8", errors="replace"),
    )


def collect_remote_winrm_telemetry(
    host: str,
    username: str,
    password: str,
    port: int = 5986,
    use_ssl: bool = True,
    verify_ssl: bool = False,
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    include_persistence: bool = False,
    timeout: int = 15,
) -> dict[str, Any]:
    """Connect to a remote Windows host over WinRM (WS-Management SOAP) and scrape processes, sockets, and Security logs."""
    clean_host = (host or "").strip()
    clean_user = (username or "").strip()
    if not clean_host or not _HOST_RE.fullmatch(clean_host):
        raise ValueError("Invalid WinRM target host or IP address.")
    if not clean_user or not password:
        raise ValueError("WinRM username and password are required.")
    if not (1 <= int(port) <= 65535):
        raise ValueError("WinRM port must be between 1 and 65535.")

    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{clean_host}:{int(port)}/wsman"
    auth = (clean_user, password)

    create_env = _wsman_envelope(
        url,
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
        "<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>",
    )
    create_root = _winrm_post(url, create_env, auth, verify_ssl, timeout)
    shell_el = create_root.find(".//rsp:ShellId", _NS)
    if shell_el is None or not shell_el.text:
        raise RuntimeError("WinRM failed to open remote shell session.")
    shell_id = shell_el.text.strip()

    all_artifacts: list[ForensicArtifact] = []
    sources: dict[str, int] = {"processes": 0, "network_sockets": 0, "auth_security_logs": 0, "persistence": 0, "sigma_matches": 0}
    warnings: list[str] = []
    remote_hostname = clean_host

    try:
        hn_out, _ = _run_winrm_cmd(url, shell_id, "hostname", auth, verify_ssl, timeout)
        if hn_out.strip():
            remote_hostname = hn_out.strip().splitlines()[0].strip()

        if include_processes:
            ps_out, ps_err = _run_winrm_cmd(
                url,
                shell_id,
                'powershell -NoProfile -Command "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json"',
                auth,
                verify_ssl,
                timeout,
            )
            if ps_out.strip():
                procs = parse_windows_ps_json(ps_out, remote_hostname)
                all_artifacts.extend(procs)
                sources["processes"] = len(procs)
            elif ps_err.strip():
                warnings.append(f"WinRM process warning: {ps_err.strip()[:160]}")

        if include_sockets:
            ns_out, ns_err = _run_winrm_cmd(url, shell_id, "netstat -ano", auth, verify_ssl, timeout)
            if ns_out.strip():
                socks = parse_windows_netstat_output(ns_out, remote_hostname)
                all_artifacts.extend(socks)
                sources["network_sockets"] = len(socks)
            elif ns_err.strip():
                warnings.append(f"WinRM socket warning: {ns_err.strip()[:160]}")

        if include_logs:
            ev_out, ev_err = _run_winrm_cmd(
                url,
                shell_id,
                "wevtutil qe Security /c:40 /f:RenderedText /rd:true",
                auth,
                verify_ssl,
                timeout,
            )
            if ev_out.strip():
                ev_arts = parse_windows_wevtutil_output(ev_out, remote_hostname, limit=40)
                all_artifacts.extend(ev_arts)
                sources["auth_security_logs"] = len(ev_arts)
            elif ev_err.strip():
                warnings.append(f"WinRM Security log warning: {ev_err.strip()[:160]}")

        if include_persistence:
            pr_out, pr_err = _run_winrm_cmd(
                url,
                shell_id,
                'powershell -NoProfile -Command "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -ErrorAction SilentlyContinue | Out-String; schtasks /query /fo LIST | Select-String \'TaskName:|Task To Run:\'"',
                auth,
                verify_ssl,
                timeout,
            )
            if pr_out.strip():
                pers_arts = parse_persistence_text(pr_out, remote_hostname, mitre_id="T1547.001")
                all_artifacts.extend(pers_arts)
                sources["persistence"] = len(pers_arts)
            elif pr_err.strip():
                warnings.append(f"WinRM persistence warning: {pr_err.strip()[:160]}")
    finally:
        try:
            del_env = _wsman_envelope(
                url,
                "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
                "",
                shell_id=shell_id,
            )
            _winrm_post(url, del_env, auth, verify_ssl, timeout)
        except Exception:
            pass

    sigma_hits = scan_artifacts_with_sigma(all_artifacts)
    all_artifacts.extend(sigma_hits)
    sources["sigma_matches"] = len(sigma_hits)

    return {
        "target_host": clean_host,
        "remote_os": "Windows (WinRM)",
        "hostname": remote_hostname,
        "collected_at": utc_now_iso(),
        "artifacts": all_artifacts,
        "sources": sources,
        "warnings": warnings,
    }
