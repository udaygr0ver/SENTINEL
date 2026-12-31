from __future__ import annotations

import base64
import gzip
import ipaddress
import json
import math
import os
import re
import socket
import urllib.parse
from typing import Any

from langchain_core.messages import ToolMessage
from langchain_core.tools import tool

from src.kb.retriever import get_mitre_mapping


@tool
def lookup_mitre(query: str, category: str = "") -> str:
    """Lookup ATT&CK techniques, APT groups, malware/tools, or mitigations in local ChromaDB."""
    results = get_mitre_mapping(query, top_k=3, category=category or None)
    if not results:
        return "No matching MITRE ATT&CK objects found."

    out = []
    for r in results:
        cat = str(r.get("category") or "technique").upper()
        out.append(f"[{cat}] ID: {r['technique_id']} | Name: {r['name']} | Desc: {r['description']}")
    return "\n".join(out)


def _decode_single_layer(payload: str) -> str | None:
    """Attempt Base64 (UTF-16LE / gzip / UTF-8), Hex, or URL decoding on a string."""
    s = payload.strip()
    if not s:
        return None

    # URL-encoded check
    if "%" in s and re.search(r"%[0-9a-fA-F]{2}", s):
        unquoted = urllib.parse.unquote(s)
        if unquoted != s:
            return unquoted

    # Hex check (even length >= 8, only hex chars)
    if len(s) >= 8 and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
        try:
            raw = bytes.fromhex(s)
            text = raw.decode("utf-8", errors="ignore")
            if text and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.85:
                return text
        except ValueError:
            pass

    # Base64 check: disallow spaces inside plaintext sentences; allow line breaks only
    if " " in s or "\t" in s:
        return None
    b64_candidate = s.replace("\r", "").replace("\n", "")
    if len(b64_candidate) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", b64_candidate):
        # Plain lowercase/English identifiers without padding or mixed base64 charset shouldn't be over-decoded
        if b64_candidate.isalpha() and len(b64_candidate) < 16 and "=" not in b64_candidate:
            return None
        padded = b64_candidate + "=" * (-len(b64_candidate) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            if raw.startswith(b"\x1f\x8b"):
                raw = gzip.decompress(raw)
            # Detect UTF-16LE (common in PowerShell -EncodedCommand)
            if b"\x00" in raw[:8]:
                try:
                    text = raw.decode("utf-16-le")
                    if text.strip() and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text.strip("\x00")):
                        return text.strip("\x00")
                except UnicodeDecodeError:
                    pass
            text = raw.decode("utf-8", errors="strict")
            if text and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
                return text
        except Exception:
            pass
    return None


@tool
def decode_base64_payload(encoded_str: str) -> str:
    """Recursively decodes obfuscated payloads (Base64, PowerShell UTF-16LE, Gzip, Hex, URL encoding)."""
    current = encoded_str.strip()
    layers: list[str] = []
    for _ in range(4):
        decoded = _decode_single_layer(current)
        if not decoded or decoded == current:
            break
        layers.append(decoded)
        current = decoded

    if not layers:
        return f"Could not decode payload cleanly; raw input: {encoded_str[:200]}"
    if len(layers) == 1:
        return layers[0]
    return f"Decoded ({len(layers)} layers) -> {layers[-1]}"


@tool
def calculate_entropy(text: str) -> str:
    """Computes Shannon entropy and sliding-window peak entropy to detect encryption, packing, or DNS tunneling."""
    if not text:
        return json.dumps({"length": 0, "shannon_entropy": 0.0, "max_window_entropy": 0.0, "anomalous": False})

    def _entropy(s: str) -> float:
        n = len(s)
        return sum(-(s.count(ch) / n) * math.log(s.count(ch) / n, 2) for ch in set(s))

    overall = _entropy(text)
    window = 32
    max_win = overall
    if len(text) > window:
        max_win = max(_entropy(text[i : i + window]) for i in range(0, len(text) - window + 1, 4))

    anomalous = overall > 4.5 or max_win > 4.6
    return json.dumps({
        "length": len(text),
        "shannon_entropy": round(overall, 3),
        "max_window_entropy": round(max_win, 3),
        "anomalous": anomalous,
    })


@tool
def whois_dns_lookup(indicator: str) -> str:
    """Classifies an IP/domain locally (RFC1918/Loopback/Reserved) and optionally performs local DNS lookup."""
    val = indicator.strip()
    try:
        ip_obj = ipaddress.ip_address(val)
        classification = "public"
        if ip_obj.is_loopback:
            classification = "loopback"
        elif ip_obj.is_private:
            classification = "private_rfc1918"
        elif ip_obj.is_reserved or ip_obj.is_multicast:
            classification = "reserved"

        hostname = None
        if os.environ.get("SENTINEL_AIRGAPPED", "1") != "1" and classification == "public":
            try:
                socket.setdefaulttimeout(1.5)
                hostname = socket.gethostbyaddr(val)[0]
            except OSError:
                hostname = None

        return json.dumps({
            "indicator": val,
            "type": f"IPv{ip_obj.version}",
            "scope": classification,
            "reverse_dns": hostname,
            "airgapped": os.environ.get("SENTINEL_AIRGAPPED", "1") == "1",
        })
    except ValueError:
        tld = val.rsplit(".", 1)[-1].lower() if "." in val else ""
        resolved_ip = None
        if os.environ.get("SENTINEL_AIRGAPPED", "1") != "1":
            try:
                socket.setdefaulttimeout(1.5)
                resolved_ip = socket.gethostbyname(val)
            except OSError:
                resolved_ip = None
        return json.dumps({
            "indicator": val,
            "type": "domain",
            "tld": tld,
            "is_internal": tld in ("local", "corp", "internal", "lan"),
            "resolved_ip": resolved_ip,
            "airgapped": os.environ.get("SENTINEL_AIRGAPPED", "1") == "1",
        })


@tool
def extract_iocs(text: str) -> str:
    """Deterministically extracts IPv4 addresses, URLs, domains, and MD5/SHA1/SHA256 hashes from raw text."""
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>]+", text)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    hashes = sorted(set(re.findall(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b", text)))
    domains = sorted(set(re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,10}\b", text)))
    return json.dumps({"urls": urls, "ips": ips, "hashes": hashes, "domains": domains})


FORENSIC_TOOLS = [
    lookup_mitre,
    decode_base64_payload,
    calculate_entropy,
    whois_dns_lookup,
    extract_iocs,
]

_TOOLS_BY_NAME = {t.name: t for t in FORENSIC_TOOLS}


def invoke_with_tools(chat: Any, messages: list[Any], tools: list[Any] | None = None, max_rounds: int = 3) -> Any:
    """Invokes an LLM with bound forensic tools and executes any returned tool calls, falling back safely."""
    active_tools = tools or FORENSIC_TOOLS
    if not hasattr(chat, "bind_tools"):
        return chat.invoke(messages)

    try:
        bound_chat = chat.bind_tools(active_tools)
        convo = list(messages)
        response = bound_chat.invoke(convo)

        for _ in range(max_rounds):
            tool_calls = getattr(response, "tool_calls", None) or []
            if not tool_calls:
                return response
            convo.append(response)
            for tc in tool_calls:
                name = tc.get("name")
                args = tc.get("args", {})
                tc_id = tc.get("id", name or "tool_call")
                tool_fn = _TOOLS_BY_NAME.get(name)
                if tool_fn is None:
                    result = f"Unknown tool: {name}"
                else:
                    try:
                        result = tool_fn.invoke(args)
                    except Exception as err:
                        result = f"Tool error ({name}): {err}"
                convo.append(ToolMessage(content=str(result), tool_call_id=str(tc_id)))
            response = bound_chat.invoke(convo)
        return response
    except Exception:
        return chat.invoke(messages)
