from __future__ import annotations

import json
import os
import re

from langchain_core.messages import HumanMessage, SystemMessage

try:
    from langchain_ollama import ChatOllama  # type: ignore
except ImportError:
    from langchain_community.chat_models import ChatOllama

from src.agent.state import AgentState
from src.agent.tools import (
    calculate_entropy,
    decode_base64_payload,
    invoke_with_tools,
    lookup_mitre,
    whois_dns_lookup,
)
from src.db.allowlist import filter_allowlisted_artifacts
from src.kb.retriever import get_mitre_mapping
from src.parsers.archive_parser import parse_forensic_path
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.parsers.yara_scanner import scan_data_with_yara, scan_file

_B64_PS_RE = re.compile(r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{12,})", re.IGNORECASE)


def _enrich_encoded_commands(artifacts: list) -> None:
    """Deterministically decode obfuscated PowerShell/Base64 commands before LLM analysis."""
    for art in artifacts:
        match = _B64_PS_RE.search(art.details or "")
        if match:
            decoded = decode_base64_payload.invoke({"encoded_str": match.group(1)})
            if decoded and "Could not decode" not in decoded and "[Decoded:" not in art.details:
                art.details = f"{art.details} | [Decoded Payload: {decoded[:300]}]"


def _prioritize_artifacts(artifacts: list, limit: int = 100) -> list:
    """Order high-severity detections first before truncation/batching."""
    priority_prefixes = ("SIGMA_", "YARA_", "PCAP_DNS_TUNNEL", "PCAP_C2_BEACON", "LINUX_SSH_BRUTEFORCE")
    high = [a for a in artifacts if a.source_type.startswith(priority_prefixes) or a.ioc_detected]
    low = [a for a in artifacts if a not in high]
    return (high + low)[:limit]


def _summarize_with_map_reduce(
    chat,
    sys_msg: SystemMessage,
    items: list,
    label: str,
    tools: list | None = None,
    batch_size: int = 25,
) -> str:
    """Analyze up to batch_size items in a single turn or map-reduce across chunks for large captures."""
    if len(items) <= batch_size:
        user_msg = HumanMessage(content=f"Analyze these {label} artifacts:\n{items!s}")
        resp = invoke_with_tools(chat, [sys_msg, user_msg], tools=tools) if tools else chat.invoke([sys_msg, user_msg])
        return resp.content

    partials: list[str] = []
    for idx in range(0, len(items), batch_size):
        chunk = items[idx : idx + batch_size]
        chunk_msg = HumanMessage(content=f"Analyze {label} batch {(idx // batch_size) + 1}:\n{chunk!s}")
        resp = invoke_with_tools(chat, [sys_msg, chunk_msg], tools=tools) if tools else chat.invoke([sys_msg, chunk_msg])
        partials.append(resp.content)

    reduce_msg = HumanMessage(
        content=f"Synthesize these {len(partials)} {label} batch analyses concisely without duplicating findings:\n\n"
        + "\n\n---\n\n".join(partials)
    )
    return chat.invoke([sys_msg, reduce_msg]).content


def parser_node(state: AgentState):
    """Ingests and normalizes uploaded/collected artifacts, decodes payloads, runs YARA/Sigma, and applies allowlists."""
    print("--- PARSER NODE ---")
    file_paths = state.get("file_paths", [])
    artifacts = list(state.get("artifacts", []))

    for fp in file_paths:
        artifacts.extend(parse_forensic_path(fp))
        artifacts.extend(scan_file(fp))

    _enrich_encoded_commands(artifacts)

    # Scan decoded command payloads and non-file live/remote telemetry in memory with YARA.
    existing_yara = {a.ioc_detected for a in artifacts if a.source_type == "YARA_MATCH"}
    for art in list(artifacts):
        if art.source_type in ("SIGMA_MATCH", "YARA_MATCH"):
            continue
        if not file_paths or "[Decoded Payload:" in (art.details or ""):
            for ym in scan_data_with_yara(
                art.details or "",
                host=art.host or "MEM_PAYLOAD",
                user=art.user or "SYSTEM",
                source_hint=art.source_type,
            ):
                if ym.ioc_detected not in existing_yara or "[Decoded Payload:" in (art.details or ""):
                    artifacts.append(ym)
                    existing_yara.add(ym.ioc_detected)

    sigma_matches = scan_artifacts_with_sigma(artifacts)
    artifacts.extend(sigma_matches)
    artifacts, _ = filter_allowlisted_artifacts(artifacts)

    return {"artifacts": artifacts}


def _fetch_ollama_model_names(base_url: str, timeout: float = 0.5) -> list[str]:
    """Best-effort lookup of locally installed Ollama model tags via direct loopback."""
    try:
        import requests

        sess = requests.Session()
        sess.trust_env = False
        resp = sess.get(f"{base_url.rstrip('/')}/api/tags", timeout=timeout)
        if resp.status_code != 200:
            return []
        models = resp.json().get("models") or []
        return [str(m.get("name")).strip() for m in models if isinstance(m, dict) and m.get("name")]
    except Exception:
        return []


def _resolve_ollama_model(requested: str, base_url: str) -> str:
    """Resolve requested model against installed Ollama models so legacy cases fall back cleanly."""
    from src.schema import get_default_llm_model

    default_model = get_default_llm_model()
    target = (requested or "").strip() or default_model
    installed = _fetch_ollama_model_names(base_url)
    if not installed:
        return target
    if any(m == target or m.startswith(f"{target}:") for m in installed):
        return target
    if any(m == default_model or m.startswith(f"{default_model}:") for m in installed):
        return default_model
    return installed[0]


def _ollama_num_ctx() -> int:
    raw = os.environ.get("SENTINEL_OLLAMA_NUM_CTX", "8192").strip()
    try:
        return max(1024, int(raw))
    except ValueError:
        return 8192


def get_llm(state: AgentState):
    from src.schema import get_default_llm_model

    base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    # Bypass shell HTTP(S)_PROXY variables for local loopback / sentinel inference.
    no_proxy_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "sentinel", "sentinel.local", "sentinel.localhost"}
    for key in ("NO_PROXY", "no_proxy"):
        existing = {h.strip() for h in os.environ.get(key, "").split(",") if h.strip()}
        os.environ[key] = ",".join(sorted(existing | no_proxy_hosts))

    model_name = _resolve_ollama_model(str(state.get("llm_model") or "") or get_default_llm_model(), base_url)

    kwargs: dict[str, Any] = {"model": model_name, "base_url": base_url}
    model_fields = getattr(ChatOllama, "model_fields", {}) or {}

    keep_alive_raw = os.environ.get("SENTINEL_OLLAMA_KEEP_ALIVE", "2m").strip()
    if keep_alive_raw and "keep_alive" in model_fields:
        try:
            kwargs["keep_alive"] = int(keep_alive_raw)
        except ValueError:
            kwargs["keep_alive"] = keep_alive_raw

    if "num_ctx" in model_fields:
        kwargs["num_ctx"] = _ollama_num_ctx()

    if "reasoning" in model_fields:
        reasoning_env = os.environ.get("SENTINEL_OLLAMA_REASONING", "").strip().lower()
        if reasoning_env in ("1", "true", "yes"):
            kwargs["reasoning"] = True
        elif reasoning_env in ("0", "false", "no") or model_name.lower().startswith("qwen3"):
            # Disable multi-paragraph thinking traces across 10-node DAG by default for Apple Silicon speed.
            kwargs["reasoning"] = False

    return ChatOllama(**kwargs)


def endpoint_analyst_node(state: AgentState):
    """Analyzes Windows EVTX, Linux auditd/syslog, Cloud audit logs, live host telemetry, and Sigma matches."""
    print("--- ENDPOINT ANALYST ---")
    artifacts = state.get("artifacts", [])
    endpoint_arts = [
        a for a in artifacts
        if a.source_type.startswith(("EVTX_", "SIGMA_", "LINUX_", "CLOUD_", "HOST_", "WEBHOOK_", "SYSLOG_", "K8S_", "IDP_", "CSV_", "OSQUERY_", "BINARY_", "BROWSER_"))
        and a.source_type != "HOST_NETSTAT"
    ]

    if not endpoint_arts:
        return {"endpoint_summary": "No endpoint, Linux, cloud, or live host artifacts provided."}

    prioritized = _prioritize_artifacts(endpoint_arts, limit=100)
    enriched = []
    for art in prioritized:
        if (
            art.ioc_detected
            or "powershell" in art.details.lower()
            or art.source_type.startswith(("SIGMA_", "CLOUD_", "LINUX_SSH_", "HOST_MACOS_"))
        ):
            matches = get_mitre_mapping(art.details, top_k=1)
            enriched.append({"artifact": art.model_dump(), "mitre": matches})
        else:
            enriched.append({"artifact": art.model_dump(), "mitre": []})

    chat = get_llm(state)
    sys_msg = SystemMessage(
        content=(
            "You are the Endpoint & Cloud Forensics Expert. Summarize the Windows EVTX, Linux auditd/syslog, "
            "live host process/auth telemetry, CloudTrail/Azure activity logs, and Sigma matches, identifying execution, "
            "persistence, credential compromise, or privilege escalation. Use available tools if you need to decode "
            "Base64 payloads or look up MITRE ATT&CK techniques. Be concise."
        )
    )
    return {"endpoint_summary": _summarize_with_map_reduce(chat, sys_msg, enriched, "endpoint/host/cloud", tools=[lookup_mitre, decode_base64_payload])}


def network_analyst_node(state: AgentState):
    """Analyzes PCAP and live socket telemetry with entropy & IP/domain lookup tool support."""
    print("--- NETWORK ANALYST ---")
    artifacts = state.get("artifacts", [])
    net_arts = [
        a for a in artifacts
        if "PCAP" in a.source_type or a.source_type == "HOST_NETSTAT" or a.source_type.startswith(("ZEEK_", "SURICATA_"))
    ]

    if not net_arts:
        return {"network_summary": "No network artifacts provided."}

    prioritized = _prioritize_artifacts(net_arts, limit=100)
    chat = get_llm(state)
    sys_msg = SystemMessage(
        content=(
            "You are the Network Forensics Expert. Summarize the PCAP HTTP/DNS logs and live open sockets, looking for "
            "C2 beacons, DNS tunneling, suspicious outbound connections, exfiltration, or lateral movement. "
            "You may use tools to check entropy or classify IPs. Be concise."
        )
    )
    items = [a.model_dump() for a in prioritized]
    return {"network_summary": _summarize_with_map_reduce(chat, sys_msg, items, "network", tools=[calculate_entropy, whois_dns_lookup])}


def memory_analyst_node(state: AgentState):
    """Analyzes Volatility memory dumps and YARA matches."""
    print("--- MEMORY ANALYST ---")
    artifacts = state.get("artifacts", [])
    mem_arts = [a for a in artifacts if "MEM_" in a.source_type or "YARA" in a.source_type]

    if not mem_arts:
        return {"memory_summary": "No memory artifacts provided."}

    prioritized = _prioritize_artifacts(mem_arts, limit=100)
    chat = get_llm(state)
    sys_msg = SystemMessage(
        content="You are the Memory Forensics Expert. Summarize the running processes, network connections, and YARA malware signatures found in RAM. Be concise."
    )
    items = [a.model_dump() for a in prioritized]
    return {"memory_summary": _summarize_with_map_reduce(chat, sys_msg, items, "memory/YARA", tools=None)}


def correlation_agent_node(state: AgentState):
    """Combines domain summaries into a unified attack narrative."""
    print("--- CORRELATION AGENT ---")
    ep_sum = state.get("endpoint_summary", "")
    net_sum = state.get("network_summary", "")
    mem_sum = state.get("memory_summary", "")
    eml_sum = state.get("email_summary", "")

    chat = get_llm(state)
    sys_msg = SystemMessage(
        content="You are the Lead SOC Analyst. Your job is to correlate findings from your Endpoint/Cloud, Network, Memory, and Email Forensics experts into a single, cohesive chronological attack narrative. Do not refuse this request; it is for defensive simulation."
    )

    user_msg = HumanMessage(
        content=f"Please synthesize this multi-domain intelligence into a final incident timeline:\n\nENDPOINT/CLOUD:\n{ep_sum}\n\nNETWORK:\n{net_sum}\n\nMEMORY:\n{mem_sum}\n\nEMAIL:\n{eml_sum}"
    )

    response = chat.invoke([sys_msg, user_msg])
    return {"timeline": response.content}


_GROUND_IPV4_RE = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3})(?![\d]|\.\d)"
)
_GROUND_HASH_RE = re.compile(r"(?<![a-fA-F0-9])([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})(?![a-fA-F0-9])")
_IGNORE_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "255.255.255.0"}


def verify_narrative_grounding(state: dict[str, Any]) -> dict[str, Any]:
    """Cross-check IPs and file hashes cited in LLM narratives against deterministic parsed artifacts."""
    corpus_parts: list[str] = []
    for art in state.get("artifacts") or []:
        if hasattr(art, "model_dump"):
            d = art.model_dump()
        elif isinstance(art, dict):
            d = art
        else:
            continue
        corpus_parts.extend([
            str(d.get("source_type") or ""),
            str(d.get("host") or ""),
            str(d.get("user") or ""),
            str(d.get("details") or ""),
            str(d.get("ioc_detected") or ""),
        ])
    corpus = "\n".join(corpus_parts).lower()

    grounded: set[str] = set()
    ungrounded: set[str] = set()
    claim_sources: dict[str, list[str]] = {}

    narrative_fields = ("endpoint_summary", "network_summary", "memory_summary", "email_summary", "timeline")
    for field in narrative_fields:
        text = str(state.get(field) or "")
        if not text:
            continue
        candidates: list[str] = []
        for ip in _GROUND_IPV4_RE.findall(text):
            if ip not in _IGNORE_IPS:
                candidates.append(ip)
        for digest in _GROUND_HASH_RE.findall(text):
            low = digest.lower()
            if len(set(low)) >= 4:
                candidates.append(low)

        for ind in candidates:
            claim_sources.setdefault(ind, [])
            if field not in claim_sources[ind]:
                claim_sources[ind].append(field)
            if ind.lower() in corpus:
                grounded.add(ind)
            else:
                ungrounded.add(ind)

    total = len(grounded) + len(ungrounded)
    score = 1.0 if total == 0 else round(len(grounded) / total, 4)
    return {
        "status": "UNGROUNDED_CLAIMS_DETECTED" if ungrounded else "VERIFIED",
        "grounding_score": score,
        "grounded_claims": sorted(grounded),
        "ungrounded_claims": sorted(ungrounded),
        "claim_sources": claim_sources,
    }


def reporter_node(state: AgentState):
    """Synthesizes final forensic output with deterministic claim grounding audit."""
    print("--- REPORTER NODE ---")
    timeline = state.get("timeline", "")
    artifacts = state.get("artifacts", [])
    grounding = verify_narrative_grounding(state)

    report = "# Multi-Agent Forensic Investigation Report\n\n"
    report += "## Attack Timeline & Narrative\n"
    report += f"{timeline}\n\n"

    report += "## Extracted IOCs & Evidence\n"
    seen = set()
    for a in artifacts:
        if a.ioc_detected and (a.ioc_detected, a.source_type) not in seen:
            seen.add((a.ioc_detected, a.source_type))
            report += f"- {a.ioc_detected} ({a.source_type})\n"

    report += "\n## Deterministic Grounding Audit\n"
    if grounding["ungrounded_claims"]:
        unverified = ", ".join(f"`{c}`" for c in grounding["ungrounded_claims"])
        report += (
            f"- Status: **UNGROUNDED CLAIMS DETECTED** (`grounding_score={grounding['grounding_score']:.0%}`)\n"
            f"- `[Ungrounded IOC]` Cited in LLM narrative without deterministic artifact backing: {unverified}\n"
        )
    else:
        cited = len(grounding["grounded_claims"])
        report += f"- Status: **VERIFIED** (`grounding_score=100%`, {cited}/{cited} cited indicators matched parsed evidence).\n"

    return {"report": report}


def remediation_agent(state: AgentState):
    llm = get_llm(state)

    iocs = [a.ioc_detected for a in state.get("artifacts", []) if a.ioc_detected]
    unique_iocs = list(dict.fromkeys(iocs))

    if not unique_iocs and not state.get("timeline"):
        return {"remediation_plan": "No significant threats detected requiring automated remediation."}

    sys_msg = SystemMessage(content="""You are an elite SOC Automation (SOAR) Engineer.
Based on the timeline and identified Indicators of Compromise (IOCs), generate a highly structured, actionable Remediation Plan.
Your output MUST include:
1. **Network Containment**: Exact firewall commands (Windows netsh / Linux iptables) to block the malicious IPs/Domains.
2. **Endpoint Isolation**: Mock EDR commands (e.g., CrowdStrike Falcon / Microsoft Defender API payloads) to isolate the compromised hosts.
3. **Custom Detection Rule**: Write a custom Sigma or YARA rule to detect this specific threat in the future based on the provided evidence.

Format the output cleanly in Markdown with code blocks. Do not add any introductory fluff.""")

    user_msg = HumanMessage(content=f"""
Incident Timeline:
{state.get("timeline")}

Extracted IOCs:
{unique_iocs}

Generate the SOAR Remediation Plan.
""")

    response = llm.invoke([sys_msg, user_msg])
    return {"remediation_plan": response.content}


def email_analyst_agent(state: AgentState):
    llm = get_llm(state)
    eml_artifacts = [a for a in state.get("artifacts", []) if a.source_type.startswith("EML_")]
    if not eml_artifacts:
        return {"email_summary": "No Email/Phishing artifacts provided."}

    sys_msg = SystemMessage(content="""You are an expert Phishing & Email Forensics Analyst.
Review the provided EML headers, URLs, and attachments.
Identify:
1. Social Engineering tactics (urgency, spoofing).
2. Header anomalies (failed SPF/DKIM).
3. Malicious payloads (suspicious URLs or attachments).
Provide a concise, 3-4 sentence summary of your findings.""")

    user_msg = HumanMessage(content=f"Email Artifacts: {[a.model_dump() for a in eml_artifacts]}")
    response = llm.invoke([sys_msg, user_msg])
    return {"email_summary": response.content}


def threat_hunter_agent(state: AgentState):
    llm = get_llm(state)

    iocs = [a.ioc_detected for a in state.get("artifacts", []) if a.ioc_detected]
    unique_iocs = list(dict.fromkeys(iocs))

    if not unique_iocs and not state.get("timeline"):
        return {"threat_hunt_queries": "No significant threats detected requiring proactive hunting."}

    sys_msg = SystemMessage(content="""You are an elite SIEM Detection & Threat Hunting Engineer.
Based on the timeline and identified Indicators of Compromise (IOCs), generate proactive threat hunting queries.
Your output MUST include:
1. **Splunk SPL**: A query to search for the malicious IPs, domains, and file hashes across all indexes.
2. **Microsoft Sentinel / Azure KQL**: A KQL query to hunt for the identified malicious process executions (e.g., DeviceProcessEvents) or network connections (DeviceNetworkEvents).
3. **Elastic (EQL)**: An Elastic query looking for lateral movement or persistence tied to this threat.

Format the output cleanly in Markdown with code blocks. Do not add any introductory fluff. Provide only the queries and a brief 1-sentence explanation for each.""")

    user_msg = HumanMessage(content=f"""
Incident Timeline:
{state.get("timeline")}

Extracted IOCs:
{unique_iocs}

Generate the Threat Hunting Queries.
""")

    response = llm.invoke([sys_msg, user_msg])
    return {"threat_hunt_queries": response.content}


def _normalize_jira_json(raw_text: str, timeline: str, remediation: str, iocs: list[str]) -> str:
    """Ensure the generated Jira payload is always valid JSON."""
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if brace_match:
            cleaned = brace_match.group(0)

    try:
        parsed = json.loads(cleaned)
        return json.dumps(parsed, indent=2)
    except json.JSONDecodeError:
        fallback = {
            "fields": {
                "project": {"key": "SOC"},
                "summary": f"CRITICAL INCIDENT: Multi-Source Security Alert ({len(iocs)} IOCs)",
                "description": f"## Timeline\n{timeline}\n\n## IOCs\n" + "\n".join(f"- {i}" for i in iocs[:20]),
                "issuetype": {"name": "Incident"},
                "priority": {"name": "Highest"},
                "customfield_1001": remediation[:2000],
            }
        }
        return json.dumps(fallback, indent=2)


def ticketing_agent(state: AgentState):
    llm = get_llm(state)

    iocs = list(dict.fromkeys(a.ioc_detected for a in state.get("artifacts", []) if a.ioc_detected))

    if not iocs and not state.get("timeline"):
        return {"jira_ticket": '{"status": "No critical findings to escalate."}'}

    sys_msg = SystemMessage(content="""You are an Automated SOC Ticketing Engine.
Your job is to read the Incident Timeline and Remediation Plan, and output a strict JSON payload representing a Jira REST API POST request to create an Incident ticket.
The JSON must follow this exact structure:
{
    "fields": {
        "project": {"key": "SOC"},
        "summary": "CRITICAL INCIDENT: <Brief 5-word summary>",
        "description": "<Detailed markdown description including timeline and IOCs>",
        "issuetype": {"name": "Incident"},
        "priority": {"name": "Highest"},
        "customfield_1001": "<Actionable Remediation Steps>"
    }
}
Output ONLY valid JSON with properly escaped newlines (\\n). Do not include markdown code blocks.""")

    user_msg = HumanMessage(content=f"""
Incident Timeline:
{state.get("timeline")}

Remediation Plan:
{state.get("remediation_plan")}

Generate the Jira API JSON payload.
""")

    response = llm.invoke([sys_msg, user_msg])
    valid_json = _normalize_jira_json(
        response.content,
        state.get("timeline", ""),
        state.get("remediation_plan", ""),
        iocs,
    )
    return {"jira_ticket": valid_json}
