import os
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

SUPPORTED_FORENSIC_EXTENSIONS = (
    ".evtx",
    ".pcap",
    ".pcapng",
    ".cap",
    ".raw",
    ".mem",
    ".vmem",
    ".eml",
    ".log",
    ".audit",
    ".json",
    ".jsonl",
    ".csv",
    ".zip",
    ".exe",
    ".dll",
    ".sys",
    ".elf",
    ".so",
    ".bin",
    ".dylib",
    ".zsh_history",
    ".bash_history",
    ".history",
    ".sqlite",
    ".db",
)

DEFAULT_LLM_MODEL = "qwen3.5:9b"


def get_default_llm_model() -> str:
    """Return the configured default Ollama model name (overridable via SENTINEL_DEFAULT_MODEL)."""
    val = os.environ.get("SENTINEL_DEFAULT_MODEL", DEFAULT_LLM_MODEL).strip()
    return val or DEFAULT_LLM_MODEL


def get_custom_rules_dir(kind: str) -> str:
    """Return writable custom rules subdirectory (sigma or yara) under data/custom_rules."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base = os.environ.get("SENTINEL_CUSTOM_RULES_DIR", os.path.join(root, "data", "custom_rules"))
    return os.path.join(base, kind)


def utc_now_iso() -> str:
    """Return an ISO 8601 UTC timestamp string ending in 'Z'."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unix_to_iso(ts: float) -> str:
    """Convert a UNIX epoch timestamp to an ISO 8601 UTC string ending in 'Z'."""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ForensicArtifact(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "timestamp": "2026-08-19T10:15:30Z",
                "source_type": "EVTX_4688",
                "host": "WORKSTATION-01",
                "user": "SYSTEM",
                "details": "powershell.exe -enc <base64 payload>",
                "ioc_detected": "192.168.1.50"
            }
        }
    )

    timestamp: str = Field(..., description="ISO 8601 timestamp of the event")
    source_type: str = Field(..., description="Source of the artifact (e.g., EVTX_4688, PCAP_DNS, MEM_PSLIST)")
    host: Optional[str] = Field(None, description="Hostname or IP address of the source")
    user: Optional[str] = Field(None, description="User associated with the event")
    details: str = Field(..., description="Details of the event (e.g., command line, DNS query, process name)")
    ioc_detected: Optional[str] = Field(None, description="Extracted Indicator of Compromise (e.g., IP, Hash, Domain)")
