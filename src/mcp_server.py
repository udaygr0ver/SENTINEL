from __future__ import annotations

import json
import os
import sys
from typing import Any

# Ensure project root is importable when launched as a script or module
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.agent.tools import (
    calculate_entropy,
    decode_base64_payload,
    extract_iocs,
    lookup_mitre,
    whois_dns_lookup,
)
from src.collectors.host_scraper import collect_live_host_telemetry
from src.collectors.live_ingest import get_live_buffer
from src.db.case_manager import diff_cases, get_all_cases, get_case, search_iocs_across_cases
from src.kb.ingest_mitre import get_kb_stats
from src.parsers.archive_parser import parse_forensic_path
from src.parsers.sigma_scanner import load_sigma_rules, scan_artifacts_with_sigma
from src.parsers.yara_scanner import scan_file
from src.schema import SUPPORTED_FORENSIC_EXTENSIONS

_SUPPORTED_MCP_EXTS = SUPPORTED_FORENSIC_EXTENSIONS

SERVER_INFO = {
    "name": "sentinel-dfir-mcp",
    "version": "3.0.0",
}
PROTOCOL_VERSION = "2024-11-05"


def _parse_any_file(file_path: str) -> list[dict[str, Any]]:
    """Parse a supported forensic artifact file and attach Sigma/YARA detections."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    if not file_path.lower().endswith(_SUPPORTED_MCP_EXTS):
        raise ValueError(f"Unsupported artifact extension: {file_path}")

    artifacts = parse_forensic_path(file_path)
    artifacts.extend(scan_file(file_path))
    artifacts.extend(scan_artifacts_with_sigma(artifacts))
    return [a.model_dump() for a in artifacts]


MCP_TOOLS = [
    {
        "name": "parse_forensic_file",
        "description": "Parse a forensic artifact (.evtx, .pcap, .pcapng, .eml, .log, .audit, .json, .csv, .zip, .mem) and run Sigma/YARA detections.",
        "inputSchema": {
            "type": "object",
            "properties": {"file_path": {"type": "string", "description": "Path to the forensic file on disk"}},
            "required": ["file_path"],
        },
    },
    {
        "name": "lookup_mitre_attack",
        "description": "Query local ChromaDB vector store for matching MITRE ATT&CK techniques, APT groups, software, or mitigations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Behavior, tool, or command line to map to ATT&CK"},
                "category": {
                    "type": "string",
                    "description": "Optional STIX category filter: technique, group, software, or mitigation",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "decode_obfuscated_payload",
        "description": "Recursively decode Base64, UTF-16LE PowerShell, Gzip, Hex, or URL-encoded strings.",
        "inputSchema": {
            "type": "object",
            "properties": {"encoded_str": {"type": "string", "description": "Encoded string payload"}},
            "required": ["encoded_str"],
        },
    },
    {
        "name": "calculate_shannon_entropy",
        "description": "Measure Shannon entropy & sliding-window entropy to detect DNS tunneling or packed payloads.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "String or domain to measure"}},
            "required": ["text"],
        },
    },
    {
        "name": "classify_network_indicator",
        "description": "Classify an IP address or domain locally (RFC1918/loopback/internal vs external).",
        "inputSchema": {
            "type": "object",
            "properties": {"indicator": {"type": "string", "description": "IPv4/IPv6 address or domain"}},
            "required": ["indicator"],
        },
    },
    {
        "name": "extract_iocs_from_text",
        "description": "Deterministically extract IPv4s, URLs, domains, and hashes from unstructured log text.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "Raw forensic log text"}},
            "required": ["text"],
        },
    },
    {
        "name": "list_forensic_cases",
        "description": "List archived forensic investigation cases stored in SENTINEL SQLite.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_forensic_case",
        "description": "Retrieve full timeline, summaries, and extracted artifacts for a case ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"case_id": {"type": "string", "description": "Case UUID"}},
            "required": ["case_id"],
        },
    },
    {
        "name": "scrape_live_host",
        "description": "Scrape live OS processes, network sockets, and authentication logs with Sigma matching.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_processes": {"type": "boolean"},
                "include_sockets": {"type": "boolean"},
                "include_logs": {"type": "boolean"},
                "log_minutes": {"type": "integer"},
            },
        },
    },
    {
        "name": "search_iocs_across_cases",
        "description": "Search all archived SQLite cases for a matching IP, hash, user, host, or MITRE TTP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "IOC, host, username, or ATT&CK technique ID"},
                "limit": {"type": "integer"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "compare_forensic_cases",
        "description": "Diff two forensic case IDs and return added/removed artifacts, IOCs, and new ATT&CK TTPs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_case_id": {"type": "string", "description": "Baseline Case UUID"},
                "target_case_id": {"type": "string", "description": "Target Case UUID"},
            },
            "required": ["base_case_id", "target_case_id"],
        },
    },
    {
        "name": "get_live_telemetry",
        "description": "Read recent events from the persistent SQLite webhook & syslog live_events buffer.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer"}},
        },
    },
]


def _execute_tool(name: str, arguments: dict[str, Any]) -> str:
    if name == "parse_forensic_file":
        return json.dumps(_parse_any_file(arguments["file_path"]), indent=2)
    if name == "lookup_mitre_attack":
        return lookup_mitre.invoke({"query": arguments["query"], "category": arguments.get("category", "")})
    if name == "decode_obfuscated_payload":
        return decode_base64_payload.invoke({"encoded_str": arguments["encoded_str"]})
    if name == "calculate_shannon_entropy":
        return calculate_entropy.invoke({"text": arguments["text"]})
    if name == "classify_network_indicator":
        return whois_dns_lookup.invoke({"indicator": arguments["indicator"]})
    if name == "extract_iocs_from_text":
        return extract_iocs.invoke({"text": arguments["text"]})
    if name == "list_forensic_cases":
        return json.dumps(get_all_cases(), indent=2)
    if name == "get_forensic_case":
        case = get_case(arguments["case_id"])
        return json.dumps(case, indent=2) if case else json.dumps({"error": "Case not found"})
    if name == "scrape_live_host":
        res = collect_live_host_telemetry(
            include_processes=arguments.get("include_processes", True),
            include_sockets=arguments.get("include_sockets", True),
            include_logs=arguments.get("include_logs", False),
            log_minutes=arguments.get("log_minutes", 15),
        )
        return json.dumps({
            "os_platform": res["os_platform"],
            "hostname": res["hostname"],
            "sources": res["sources"],
            "artifacts": [a.model_dump() for a in res["artifacts"]],
        }, indent=2)
    if name == "search_iocs_across_cases":
        return json.dumps(search_iocs_across_cases(arguments["query"], limit=int(arguments.get("limit", 50))), indent=2)
    if name == "compare_forensic_cases":
        base_c = get_case(arguments["base_case_id"])
        target_c = get_case(arguments["target_case_id"])
        if not base_c or not target_c:
            return json.dumps({"error": "Both base_case_id and target_case_id must exist."})
        return json.dumps(diff_cases(base_c, target_c), indent=2)
    if name == "get_live_telemetry":
        return json.dumps({"events": get_live_buffer(limit=int(arguments.get("limit", 50)))}, indent=2)
    raise KeyError(f"Unknown MCP tool: {name}")


def handle_mcp_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request and return a response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    # Notifications have no id and expect no reply
    if req_id is None and method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": SERVER_INFO,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": MCP_TOOLS}
        elif method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            output_text = _execute_tool(tool_name, arguments)
            result = {"content": [{"type": "text", "text": output_text}], "isError": False}
        elif method == "resources/list":
            result = {
                "resources": [
                    {
                        "uri": "sentinel://cases",
                        "name": "SENTINEL Case Archive",
                        "mimeType": "application/json",
                    },
                    {
                        "uri": "sentinel://rules/sigma",
                        "name": "Loaded Sigma Detection Rules",
                        "mimeType": "application/json",
                    },
                    {
                        "uri": "sentinel://kb/status",
                        "name": "MITRE ATT&CK ChromaDB KB Statistics",
                        "mimeType": "application/json",
                    },
                ]
            }
        elif method == "resources/read":
            uri = params.get("uri", "")
            if uri == "sentinel://cases":
                text = json.dumps(get_all_cases(), indent=2)
            elif uri == "sentinel://rules/sigma":
                text = json.dumps(load_sigma_rules(), indent=2)
            elif uri == "sentinel://kb/status":
                text = json.dumps(get_kb_stats(), indent=2)
            else:
                raise ValueError(f"Unknown resource URI: {uri}")
            result = {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": str(exc)},
        }


def serve_stdio() -> None:
    """Run the MCP server over standard input/output (JSON-RPC line-delimited)."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_mcp_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
