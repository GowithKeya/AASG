"""Metadata-only audit records; never persist caller-provided contents or secret matches."""
import json
from typing import Any

KNOWN_TOOLS = {"read_doc", "search_records", "send_email", "http_post", "delete_file"}
SENSITIVITIES = {"public", "internal", "confidential"}
TRUSTS = {"trusted", "untrusted"}

def tool_label(tool: str | None) -> str | None:
    return tool if tool is None or (isinstance(tool, str) and tool in KNOWN_TOOLS) else "[unrecognized tool]"

def redacted_args(args_json: str | None) -> str | None:
    if args_json is None:
        return None
    # Do not even retain argument keys: attacker-controlled keys may contain private data.
    return json.dumps({"redacted": True}, separators=(",", ":"))

def redact_preview(value: str | None) -> str | None:
    return None if value is None else "[content omitted]"

def redact_evidence(evidence: dict[str, Any] | None) -> dict[str, Any]:
    if not evidence:
        return {}
    safe: dict[str, Any] = {}
    if "tool" in evidence:
        safe["tool"] = tool_label(evidence["tool"] if isinstance(evidence["tool"], str) else "")
    if isinstance(evidence.get("tainted"), bool):
        safe["tainted"] = evidence["tainted"]
    sensitivity = evidence.get("sensitivity")
    if isinstance(sensitivity, str) and sensitivity in SENSITIVITIES:
        safe["sensitivity"] = sensitivity
    leak = evidence.get("leak")
    if isinstance(leak, dict):
        category = leak.get("category")
        safe["leak"] = {
            "found": bool(leak.get("found")),
            "category": category if isinstance(category, str) and category in {"ssn", "credit_card", "api_key", "confidential_project"} else None,
        }
    if "destination" in evidence:
        safe["destination"] = "[omitted]"
    return safe
