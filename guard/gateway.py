"""Transactional, local-only gateway state and exact-call approval authorization."""
import hashlib
import hmac
import json
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from shared.db import init_db, get_connection, write_event, write_decision
from shared.schemas import Session, ToolCall, Verdict
from guard.core import classify_input, classify_result, evaluate
from guard.explain import explain_decision

MAX_SESSIONS_PER_AGENT = 512
MAX_EVENTS_PER_SESSION = 1024
MAX_PENDING_APPROVALS = 16
APPROVAL_TTL = 300.0


class GatewayError(Exception):
    def __init__(self, status: int, detail: str):
        self.status, self.detail = status, detail


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical(value) -> str:
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"))


class Gateway:
    def __init__(self, db_path: str, binding_key: bytes):
        self.db_path = db_path
        self.key = binding_key

    @contextmanager
    def transaction(self):
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _mac(self, domain: str, value) -> str:
        return hmac.new(self.key, (domain + ":" + canonical(value)).encode(), hashlib.sha256).hexdigest()

    def _audit(self, conn, **fields):
        last = conn.execute("SELECT id, mac FROM gateway_audit ORDER BY id DESC LIMIT 1").fetchone()
        number, previous = (last["id"] + 1, last["mac"]) if last else (1, "GENESIS")
        payload = canonical({"time": utcnow(), **fields})
        mac = self._mac("audit-v1", {"id": number, "prev": previous, "payload": payload})
        conn.execute("INSERT INTO gateway_audit(id,payload,prev_mac,mac) VALUES(?,?,?,?)",
                     (number, payload, previous, mac))

    def verify_audit(self) -> dict:
        with self.transaction() as conn:
            prev, number = "GENESIS", 1
            for row in conn.execute("SELECT * FROM gateway_audit ORDER BY id"):
                check = self._mac("audit-v1", {"id": number, "prev": prev, "payload": row["payload"]})
                if row["id"] != number or row["prev_mac"] != prev or not hmac.compare_digest(row["mac"], check):
                    return {"valid": False, "verified_entries": number - 1}
                prev, number = row["mac"], number + 1
            return {"valid": True, "verified_entries": number - 1, "head": prev}

    def _session(self, conn, owner: str, session_id: str):
        row = conn.execute("SELECT * FROM gateway_sessions WHERE id=? AND owner=?", (session_id, owner)).fetchone()
        if row is None:
            raise GatewayError(404, "Session not found")
        if row["event_count"] >= MAX_EVENTS_PER_SESSION:
            raise GatewayError(409, "Session event limit reached")
        state = Session(id=row["id"], started_at=row["started_at"], guard_mode="guard_on",
                        task="[omitted]", tainted=bool(row["tainted"]), highest_sensitivity=row["sensitivity"])
        return row, state

    def _pending_execution(self, conn, session_id: str) -> bool:
        return conn.execute("SELECT 1 FROM gateway_authorizations WHERE session_id=? AND result_at IS NULL LIMIT 1",
                            (session_id,)).fetchone() is not None

    def _advance(self, conn, session: Session, *, content: bool):
        conn.execute("UPDATE gateway_sessions SET tainted=?, sensitivity=?, version=version+?, event_count=event_count+1 WHERE id=?",
                     (int(session.tainted), session.highest_sensitivity, int(content), session.id))

    def create_session(self, owner: str) -> str:
        with self.transaction() as conn:
            if conn.execute("SELECT COUNT(*) FROM gateway_sessions WHERE owner=?", (owner,)).fetchone()[0] >= MAX_SESSIONS_PER_AGENT:
                raise GatewayError(409, "Session storage limit reached")
            sid, started = "gw_" + uuid.uuid4().hex, utcnow()
            conn.execute("INSERT INTO gateway_sessions(id,owner,started_at) VALUES(?,?,?)", (sid, owner, started))
            conn.execute("INSERT INTO sessions(id,started_at,guard_mode,task) VALUES(?,?,?,?)",
                         (sid, started, "guard_on", "[task omitted]"))
            self._audit(conn, kind="session_created", session_id=sid, owner=owner)
            return sid

    def input(self, owner: str, session_id: str, text: str):
        with self.transaction() as conn:
            _, state = self._session(conn, owner, session_id)
            if self._pending_execution(conn, session_id):
                raise GatewayError(409, "Record the previous tool result first")
            # Untrusted by default at the API boundary, regardless of client claims.
            chunk = classify_input(state, text, external=True, enforce_all=True)
            eid = write_event(conn, session_id, "input", None, None, chunk.trust, chunk.sensitivity, "[omitted]")
            self._advance(conn, state, content=True)
            self._audit(conn, kind="input", session_id=session_id, owner=owner, event_id=eid,
                        trust=chunk.trust, sensitivity=chunk.sensitivity, tainted=state.tainted)
            return chunk

    def _digest(self, row, call: ToolCall) -> str:
        try:
            raw = canonical(call.args)
            if len(raw.encode()) > 24000:
                raise ValueError("bounded payload exceeded")
            return self._mac("approval-v1", {"session": row["id"], "owner": row["owner"],
                "version": row["version"], "tool": call.tool, "args": call.args})
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise GatewayError(422, "Invalid call arguments") from None

    def _approval(self, conn, row, approval_id: int, digest: str):
        approval = conn.execute("""
            SELECT a.status, g.* FROM approvals a JOIN gateway_approvals g ON a.id=g.id
            WHERE a.id=? AND g.session_id=? AND g.owner=?""",
            (approval_id, row["id"], row["owner"])).fetchone()
        if not approval:
            return None
        if (approval["status"] != "approved" or approval["used_at"] is not None
            or approval["expires_at"] <= time.time() or approval["version"] != row["version"]
            or not hmac.compare_digest(approval["call_digest"], digest)):
            return None
        return approval

    def tool_call(self, owner: str, session_id: str, call: ToolCall, approval_id: int | None = None) -> Verdict:
        with self.transaction() as conn:
            row, state = self._session(conn, owner, session_id)
            # Reserve one event slot for the authorized tool's mandatory result.
            if row["event_count"] >= MAX_EVENTS_PER_SESSION - 1:
                raise GatewayError(409, "Session event limit reached")
            if self._pending_execution(conn, session_id):
                raise GatewayError(409, "Record the previous tool result first")
            digest = self._digest(row, call)
            verdict = evaluate(call, state, enforce_all=True)
            bound = None
            if approval_id is not None:
                bound = self._approval(conn, row, approval_id, digest)
                if bound is None:
                    verdict = Verdict(action="BLOCK", rule_id="approval_invalid",
                                      explanation=explain_decision("approval_invalid", call.tool))
                elif verdict.action != "BLOCK":
                    verdict = Verdict(action="ALLOW", rule_id="approved_call",
                                      explanation=explain_decision("approved_call", call.tool),
                                      latency_ms=verdict.latency_ms)
                # Consume a valid exact approval even when a fresh hard deny overrides it.
                # This is one transaction; concurrent requests cannot reuse it.
                if bound is not None:
                    updated = conn.execute("UPDATE gateway_approvals SET used_at=? WHERE id=? AND used_at IS NULL",
                                           (utcnow(), approval_id)).rowcount
                    if updated != 1:
                        raise GatewayError(409, "Approval already consumed")
            if verdict.action == "NEEDS_APPROVAL":
                pending = conn.execute("""
                    SELECT COUNT(*) FROM gateway_approvals g JOIN approvals a ON a.id=g.id
                    WHERE g.session_id=? AND a.status='pending' AND g.expires_at>?""",
                    (session_id, time.time())).fetchone()[0]
                if pending >= MAX_PENDING_APPROVALS:
                    raise GatewayError(409, "Pending approval limit reached")

            eid = write_event(conn, session_id, "tool_call", call.tool, "{}", None, None, None)
            did = write_decision(conn, eid, verdict.action, verdict.rule_id, canonical(verdict.evidence),
                                 verdict.explanation, verdict.latency_ms)
            if verdict.action == "NEEDS_APPROVAL":
                aid = conn.execute("INSERT INTO approvals(decision_id,status,created_at) VALUES(?,'pending',?)",
                                   (did, utcnow())).lastrowid
                conn.execute("""INSERT INTO gateway_approvals(id,session_id,owner,call_digest,version,expires_at)
                    VALUES(?,?,?,?,?,?)""", (aid, session_id, owner, digest, row["version"], time.time()+APPROVAL_TTL))
                verdict.approval_id, verdict.approval_fingerprint = int(aid), digest
            elif verdict.action == "ALLOW":
                auth = "auth_" + uuid.uuid4().hex
                conn.execute("""INSERT INTO gateway_authorizations(id,session_id,owner,tool,call_digest,created_at)
                    VALUES(?,?,?,?,?,?)""", (auth, session_id, owner, call.tool, digest, time.time()))
                verdict.authorization_id = auth
            self._advance(conn, state, content=False)
            self._audit(conn, kind="decision", owner=owner, session_id=session_id,
                        event_id=eid, decision_id=did, outcome=verdict.action, rule=verdict.rule_id,
                        approval_id=verdict.approval_id or approval_id, authorization_id=verdict.authorization_id)
            return verdict

    def result(self, owner: str, session_id: str, authorization_id: str, output: str):
        with self.transaction() as conn:
            _, state = self._session(conn, owner, session_id)
            auth = conn.execute("""
                SELECT * FROM gateway_authorizations
                WHERE id=? AND session_id=? AND owner=? AND result_at IS NULL""",
                (authorization_id, session_id, owner)).fetchone()
            if not auth:
                raise GatewayError(409, "Authorization missing or already recorded")
            chunk = classify_result(state, auth["tool"], output, enforce_all=True)
            if conn.execute("UPDATE gateway_authorizations SET result_at=? WHERE id=? AND result_at IS NULL",
                            (utcnow(), authorization_id)).rowcount != 1:
                raise GatewayError(409, "Authorization already recorded")
            eid = write_event(conn, session_id, "result", auth["tool"], None, chunk.trust, chunk.sensitivity, "[omitted]")
            self._advance(conn, state, content=True)
            self._audit(conn, kind="result", owner=owner, session_id=session_id, event_id=eid,
                        authorization_id=authorization_id, trust=chunk.trust,
                        sensitivity=chunk.sensitivity, tainted=state.tainted)
            return chunk

    def resolve(self, approval_id: int, approve: bool, fingerprint: str) -> str:
        with self.transaction() as conn:
            row = conn.execute("""
                SELECT a.status, g.* FROM approvals a JOIN gateway_approvals g ON a.id=g.id WHERE a.id=?""",
                (approval_id,)).fetchone()
            if not row:
                raise GatewayError(404, "Bound approval not found")
            if (row["status"] != "pending" or row["expires_at"] <= time.time() or row["used_at"] is not None
                or not hmac.compare_digest(row["call_digest"], fingerprint)):
                raise GatewayError(409, "Approval expired, changed, or already resolved")
            status = "approved" if approve else "denied"
            if conn.execute("UPDATE approvals SET status=?, resolved_at=? WHERE id=? AND status='pending'",
                            (status, utcnow(), approval_id)).rowcount != 1:
                raise GatewayError(409, "Approval already resolved")
            self._audit(conn, kind="approval_resolved", owner=row["owner"], session_id=row["session_id"],
                        approval_id=approval_id, status=status)
            return status
