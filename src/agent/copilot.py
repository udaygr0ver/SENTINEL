from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from src.agent.nodes import get_llm
from src.schema import get_default_llm_model

_WORD_RE = re.compile(r"[a-z0-9_.-]{3,}", re.IGNORECASE)


def _select_relevant_artifacts(artifacts: list[dict[str, Any]], question: str, limit: int = 30) -> list[dict[str, Any]]:
    """Rank case artifacts by question keyword hits, Sigma/YARA matches, and IOC presence."""
    q_words = {w.lower() for w in _WORD_RE.findall(question)} - {"what", "which", "when", "where", "were", "that", "this", "with", "from", "the", "and"}
    scored: list[tuple[int, int, dict[str, Any]]] = []
    for idx, art in enumerate(artifacts):
        blob = " ".join([
            str(art.get("source_type", "")),
            str(art.get("host", "")),
            str(art.get("user", "")),
            str(art.get("details", "")),
            str(art.get("ioc_detected", "")),
        ]).lower()
        score = sum(3 for w in q_words if w in blob)
        src = str(art.get("source_type", ""))
        if src.startswith(("SIGMA_", "YARA_", "PCAP_DNS_TUNNEL", "PCAP_C2_BEACON", "LINUX_SSH_BRUTEFORCE")):
            score += 4
        if art.get("ioc_detected"):
            score += 2
        scored.append((score, -idx, art))
    scored.sort(reverse=True)
    return [item[2] for item in scored[:limit]]


def answer_case_question(
    case: dict[str, Any],
    question: str,
    llm_model: str | None = None,
    history: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Answer an interactive analyst follow-up question grounded in case evidence and prior turns."""
    q = (question or "").strip()
    if not q:
        raise ValueError("Question cannot be empty.")

    model = (llm_model or case.get("llm_model") or get_default_llm_model()).strip()
    artifacts = case.get("artifacts") or []
    selected = _select_relevant_artifacts(artifacts, q, limit=30)

    context_payload = {
        "case_id": case.get("id", "snapshot"),
        "timestamp": case.get("timestamp", ""),
        "status": case.get("status", ""),
        "total_artifacts": len(artifacts),
        "endpoint_summary": str(case.get("endpoint_summary") or "")[:1200],
        "network_summary": str(case.get("network_summary") or "")[:1200],
        "memory_summary": str(case.get("memory_summary") or "")[:800],
        "email_summary": str(case.get("email_summary") or "")[:800],
        "timeline": str(case.get("timeline") or "")[:1800],
        "report": str(case.get("report") or "")[:2000],
        "relevant_artifacts": selected,
    }

    system_msg = SystemMessage(
        content=(
            "You are SENTINEL DFIR Copilot, an incident response assistant. Answer the analyst's question "
            "strictly from the provided case artifacts, summaries, and timeline. Cite concrete hosts, usernames, "
            "timestamps, source_type values, IPs/IOCs, and MITRE ATT&CK technique IDs observed in the context. "
            "If the context does not contain enough evidence to answer part of the question, state that gap clearly."
        )
    )
    messages: list[Any] = [
        system_msg,
        HumanMessage(content=f"Case Forensic Context (JSON):\n{json.dumps(context_payload, indent=2)}"),
        AIMessage(content="I have loaded the case forensic artifacts and summaries. Ask your investigation question."),
    ]
    for turn in (history or [])[-6:]:
        if isinstance(turn, dict):
            prev_q = str(turn.get("question") or "").strip()
            prev_a = str(turn.get("answer") or "").strip()
            if prev_q and prev_a:
                messages.append(HumanMessage(content=prev_q[:600]))
                messages.append(AIMessage(content=prev_a[:1200]))
                continue
            role = str(turn.get("role") or "").lower()
            content = str(turn.get("content") or "").strip()
            if role == "user" and content:
                messages.append(HumanMessage(content=content[:600]))
            elif role == "assistant" and content:
                messages.append(AIMessage(content=content[:1200]))

    messages.append(HumanMessage(content=f"Analyst Question: {q}"))

    chat = get_llm({"llm_model": model})
    reply = chat.invoke(messages)
    answer_text = reply.content if hasattr(reply, "content") else str(reply)

    return {
        "case_id": str(case.get("id") or "snapshot"),
        "llm_model": model,
        "question": q,
        "answer": str(answer_text).strip(),
        "referenced_artifacts": len(selected),
    }
