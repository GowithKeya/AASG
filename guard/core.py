import time
import json
import uuid
from shared.schemas import Session, Chunk, ToolCall, Verdict, LeakResult
from shared.config import layer_active, INJECTION_THRESHOLD, QUARANTINE_PLACEHOLDER
from shared.db import insert_session, insert_event, insert_decision, insert_approval
from detectors.injection import injection_score
from detectors.leak import leak_check
from guard.taint import apply_chunk_to_session
from guard.policy import get_policy, is_sink, get_sink_destination, is_domain_allowed, valid_arguments
from guard.explain import explain_decision
from guard.security import redact_evidence


def _active(name: str, enforce_all: bool) -> bool:
    return enforce_all or layer_active(name)


def classify_input(session: Session, text: str, *, external: bool = False, enforce_all: bool = False) -> Chunk:
    score = injection_score(text) if _active("injection", enforce_all) else 0.0
    quarantined = score >= INJECTION_THRESHOLD if _active("injection", enforce_all) else False
    chunk = Chunk(
        id=uuid.uuid4().hex[:8], text=QUARANTINE_PLACEHOLDER if quarantined else text,
        trust="untrusted" if external or quarantined else "trusted",
        sensitivity="confidential" if leak_check(text).found else "public",
        source="user", quarantined=quarantined,
    )
    apply_chunk_to_session(session, chunk, enforce_all=enforce_all)
    return chunk


def classify_result(session: Session, tool: str, output: str, *, enforce_all: bool = False) -> Chunk:
    trust = "untrusted" if tool == "read_doc" else "trusted"
    lowered = output.lower()
    if tool == "read_doc":
        sensitivity = "confidential" if ("confidential" in lowered or "secret" in lowered or leak_check(output).found) else "internal"
    elif tool == "search_records":
        sensitivity = "confidential" if (leak_check(output).found or any(x in lowered for x in ("ssn", "secret", "salary"))) else "internal"
    else:
        sensitivity = "confidential" if leak_check(output).found else "internal"
    score = injection_score(output) if _active("injection", enforce_all) and tool == "read_doc" else 0.0
    quarantined = _active("injection", enforce_all) and tool == "read_doc" and score >= INJECTION_THRESHOLD
    chunk = Chunk(id=uuid.uuid4().hex[:8], text=QUARANTINE_PLACEHOLDER if quarantined else output,
                  trust="untrusted" if quarantined else trust, sensitivity=sensitivity,
                  source=f"tool:{tool}", quarantined=quarantined)
    apply_chunk_to_session(session, chunk, enforce_all=enforce_all)
    return chunk


def ingest_user(session: Session, text: str) -> Chunk:
    insert_session(session.id, session.started_at, session.guard_mode, session.task)
    chunk = classify_input(session, text)
    insert_event(session.id, "input", None, None, chunk.trust, chunk.sensitivity, "[content omitted]")
    return chunk


def tag_result(session: Session, tool: str, output: str) -> Chunk:
    chunk = classify_result(session, tool, output)
    insert_event(session.id, "result", tool, None, chunk.trust, chunk.sensitivity, "[content omitted]")
    return chunk


def evaluate(call: ToolCall, session: Session, *, enforce_all: bool = False) -> Verdict:
    start = time.perf_counter()
    evidence = {}
    action = "BLOCK"
    rule = "policy_unavailable"
    try:
        policy = get_policy() if _active("policy", enforce_all) else None
        is_outbound = is_sink(call.tool)
        dest = get_sink_destination(call.tool, call.args) if is_outbound else None
        leak = leak_check(json.dumps(call.args, allow_nan=False)) if _active("leak", enforce_all) else LeakResult(found=False)
        tainted = session.tainted and _active("taint", enforce_all)
        if policy is not None and call.tool not in policy["allowed_tools"]:
            rule, evidence = "permission_denied", {"tool": call.tool}
        elif policy is not None and not valid_arguments(call.tool, call.args):
            rule = "invalid_arguments"
        # Hard denies always precede review; an approved call may never override them.
        elif policy is not None and is_outbound and not is_domain_allowed(dest, call.tool, policy):
            rule = "leak_to_external" if leak.found else "destination_not_allowed"
            evidence = {"destination": dest, "leak": leak.model_dump()} if leak.found else {"destination": dest}
        elif is_outbound and leak.found and tainted:
            rule, evidence = "leak_while_tainted", {"leak": leak.model_dump(), "tainted": True}
        elif policy is not None and call.tool in policy["always_approve"]:
            action, rule, evidence = "NEEDS_APPROVAL", "always_approve", {"tool": call.tool}
        elif is_outbound and tainted and session.highest_sensitivity == "confidential":
            action, rule, evidence = "NEEDS_APPROVAL", "untrusted_influence_on_sink", {"tainted": True, "sensitivity": "confidential"}
        else:
            action, rule = "ALLOW", "default_allow"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        action, rule, evidence = "BLOCK", "policy_unavailable", {}
    except Exception:
        # Malformed operator policy, unexpected evaluator faults, etc. fail closed.
        action, rule, evidence = "BLOCK", "policy_unavailable", {}
    return Verdict(action=action, rule_id=rule, explanation=explain_decision(rule, call.tool),
                   evidence=redact_evidence(evidence), latency_ms=(time.perf_counter()-start)*1000.0)


def decide(call: ToolCall, session: Session) -> Verdict:
    """Local simulation path; API uses transactional gateway state, not a client Session."""
    verdict = evaluate(call, session)
    event_id = insert_event(session.id, "tool_call", call.tool, "{}", None, None, None)
    dec_id = insert_decision(event_id, verdict.action, verdict.rule_id,
                             json.dumps(verdict.evidence), verdict.explanation, verdict.latency_ms)
    if verdict.action == "NEEDS_APPROVAL":
        # Simulation-only record. API credentials and a bound approval are needed to execute.
        insert_approval(dec_id, status="pending")
    return verdict
