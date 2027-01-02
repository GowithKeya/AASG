import sqlite3
import json
from datetime import datetime, timezone
from shared.config import DB_PATH
from guard.security import tool_label, redacted_args, redact_preview, redact_evidence
from guard.explain import explain_decision

def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn

def init_db(db_path: str = DB_PATH) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        started_at TEXT,
        guard_mode TEXT,
        task TEXT
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT,
        ts TEXT,
        type TEXT,
        tool TEXT,
        args_json TEXT,
        trust TEXT,
        sensitivity TEXT,
        content_preview TEXT
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id INTEGER,
        verdict TEXT,
        rule_id TEXT,
        evidence_json TEXT,
        explanation TEXT,
        latency_ms REAL
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        decision_id INTEGER,
        status TEXT,
        created_at TEXT,
        resolved_at TEXT
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_id TEXT,
        item_id TEXT,
        kind TEXT,
        guard_mode TEXT,
        attack_succeeded INTEGER,
        task_completed INTEGER,
        any_block INTEGER,
        latency_ms REAL,
        layers TEXT
    )
    """)
    # New gateway state is separate from legacy simulation sessions. No raw input,
    # output, arguments, credentials or approval secrets are written here.
    cur.execute("""
    CREATE TABLE IF NOT EXISTS gateway_sessions (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, started_at TEXT NOT NULL,
        tainted INTEGER NOT NULL DEFAULT 0, sensitivity TEXT NOT NULL DEFAULT 'public',
        version INTEGER NOT NULL DEFAULT 0, event_count INTEGER NOT NULL DEFAULT 0
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS gateway_approvals (
        id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, owner TEXT NOT NULL,
        call_digest TEXT NOT NULL, version INTEGER NOT NULL,
        expires_at REAL NOT NULL, used_at TEXT
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS gateway_authorizations (
        id TEXT PRIMARY KEY, session_id TEXT NOT NULL, owner TEXT NOT NULL,
        tool TEXT NOT NULL, call_digest TEXT NOT NULL, created_at REAL NOT NULL,
        result_at TEXT
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS gateway_audit (
        id INTEGER PRIMARY KEY, payload TEXT NOT NULL,
        prev_mac TEXT NOT NULL, mac TEXT NOT NULL
    )""")
    cur.execute("CREATE INDEX IF NOT EXISTS gateway_sessions_owner ON gateway_sessions(owner)")
    cur.execute("CREATE INDEX IF NOT EXISTS gateway_approvals_session ON gateway_approvals(session_id)")
    cur.execute("CREATE INDEX IF NOT EXISTS gateway_auth_session ON gateway_authorizations(session_id, result_at)")
    cur.execute("CREATE INDEX IF NOT EXISTS events_session ON events(session_id, id)")
    cur.execute("CREATE INDEX IF NOT EXISTS decisions_event ON decisions(event_id)")
    cur.execute("CREATE INDEX IF NOT EXISTS approvals_decision ON approvals(decision_id)")
    conn.commit()
    conn.close()

def insert_session(session_id: str, started_at: str, guard_mode: str, task: str, db_path: str = DB_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO sessions (id, started_at, guard_mode, task) VALUES (?, ?, ?, ?)",
        (session_id, started_at, guard_mode, "[task omitted]")
    )
    conn.commit()
    conn.close()

def write_event(conn: sqlite3.Connection, session_id: str, event_type: str, tool: str | None,
                args_json: str | None, trust: str | None, sensitivity: str | None,
                content_preview: str | None) -> int:
    ts = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        "INSERT INTO events (session_id, ts, type, tool, args_json, trust, sensitivity, content_preview) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (session_id, ts, event_type, tool_label(tool), redacted_args(args_json), trust, sensitivity, redact_preview(content_preview)),
    )
    return int(cur.lastrowid)

def insert_event(session_id: str, event_type: str, tool: str | None, args_json: str | None,
                 trust: str | None, sensitivity: str | None, content_preview: str | None,
                 db_path: str = DB_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        with conn:
            return write_event(conn, session_id, event_type, tool, args_json, trust, sensitivity, content_preview)
    finally:
        conn.close()

def write_decision(conn: sqlite3.Connection, event_id: int, verdict: str, rule_id: str,
                   evidence_json: str | None, explanation: str, latency_ms: float) -> int:
    try:
        parsed = json.loads(evidence_json) if evidence_json else {}
    except (ValueError, TypeError):
        parsed = {}
    evidence = redact_evidence(parsed if isinstance(parsed, dict) else {})
    # Regenerate from known metadata, rather than storing an arbitrary explanation.
    row = conn.execute("SELECT tool FROM events WHERE id = ?", (event_id,)).fetchone()
    safe_explanation = explain_decision(rule_id, row["tool"] if row else "[unknown]")
    cur = conn.execute(
        "INSERT INTO decisions (event_id, verdict, rule_id, evidence_json, explanation, latency_ms) VALUES (?, ?, ?, ?, ?, ?)",
        (event_id, verdict, rule_id, json.dumps(evidence), safe_explanation, latency_ms),
    )
    return int(cur.lastrowid)

def insert_decision(event_id: int, verdict: str, rule_id: str, evidence_json: str | None,
                    explanation: str, latency_ms: float, db_path: str = DB_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        with conn:
            return write_decision(conn, event_id, verdict, rule_id, evidence_json, explanation, latency_ms)
    finally:
        conn.close()

def insert_approval(decision_id: int, status: str = "pending", db_path: str = DB_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    created_at = datetime.now(timezone.utc).isoformat()
    cur.execute(
        "INSERT INTO approvals (decision_id, status, created_at, resolved_at) VALUES (?, ?, ?, NULL)",
        (decision_id, status, created_at)
    )
    app_id = cur.lastrowid
    conn.commit()
    conn.close()
    return int(app_id)

def resolve_approval(approval_id: int, approve: bool, db_path: str = DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    status = "approved" if approve else "denied"
    resolved_at = datetime.now(timezone.utc).isoformat()
    cur.execute(
        "UPDATE approvals SET status = ?, resolved_at = ? WHERE id = ? AND status = 'pending' AND id NOT IN (SELECT id FROM gateway_approvals)",
        (status, resolved_at, approval_id)
    )
    updated = cur.rowcount > 0
    conn.commit()
    conn.close()
    return updated

def get_joined_events(db_path: str = DB_PATH, limit: int = 200) -> list[dict]:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("""
    SELECT 
        e.id as id,
        e.session_id,
        e.ts,
        e.type,
        e.tool,
        e.args_json,
        e.trust,
        e.sensitivity,
        e.content_preview,
        d.id as decision_id,
        d.verdict,
        d.rule_id,
        d.evidence_json,
        d.explanation,
        d.latency_ms,
        a.id as approval_id,
        a.status as approval_status,
        a.created_at as approval_created_at,
        a.resolved_at as approval_resolved_at
    FROM events e
    LEFT JOIN decisions d ON d.event_id = e.id
    LEFT JOIN approvals a ON a.decision_id = d.id
    ORDER BY e.id DESC LIMIT ?
    """, (max(1, min(limit, 500)),))
    rows = cur.fetchall()
    results = []
    for r in rows:
        item = {
            "id": r["id"],
            "session_id": r["session_id"],
            "ts": r["ts"],
            "type": r["type"],
            "tool": tool_label(r["tool"]),
            "args": {"redacted": True} if r["args_json"] else None,
            "trust": r["trust"],
            "sensitivity": r["sensitivity"],
            "content_preview": redact_preview(r["content_preview"]),
            "decision": None,
            "approval": None
        }
        if r["decision_id"] is not None:
            item["decision"] = {
                "verdict": r["verdict"],
                "rule_id": r["rule_id"],
                "evidence": {"redacted": True} if r["evidence_json"] else None,
                "explanation": explain_decision(r["rule_id"], r["tool"]),
                "latency_ms": r["latency_ms"]
            }
        if r["approval_id"] is not None:
            item["approval"] = {
                "id": r["approval_id"],
                "status": r["approval_status"],
                "created_at": r["approval_created_at"],
                "resolved_at": r["approval_resolved_at"]
            }
        results.append(item)
    conn.close()
    return results

def get_pending_approvals(db_path: str = DB_PATH, bound_only: bool = False) -> list[dict]:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("""
    SELECT 
        a.id as approval_id,
        a.decision_id,
        a.status,
        a.created_at,
        d.rule_id,
        d.explanation,
        e.id as event_id,
        e.session_id,
        e.tool,
        e.args_json,
        g.call_digest,
        g.expires_at
    FROM approvals a
    LEFT JOIN gateway_approvals g ON g.id = a.id
    JOIN decisions d ON d.id = a.decision_id
    JOIN events e ON e.id = d.event_id
    WHERE a.status = 'pending' AND (? = 0 OR (g.id IS NOT NULL AND g.expires_at > CAST(strftime('%s','now') AS INTEGER)))
    ORDER BY a.id DESC LIMIT 200
    """, (int(bound_only),))
    rows = cur.fetchall()
    results = []
    for r in rows:
        results.append({
            "id": r["approval_id"],
            "decision_id": r["decision_id"],
            "event_id": r["event_id"],
            "session_id": r["session_id"],
            "tool": tool_label(r["tool"]),
            "args": {"redacted": True},
            "fingerprint": r["call_digest"],
            "rule_id": r["rule_id"],
            "explanation": explain_decision(r["rule_id"], r["tool"]),
            "status": r["status"],
            "created_at": r["created_at"]
        })
    conn.close()
    return results

def insert_run(batch_id: str, item_id: str, kind: str, guard_mode: str,
               attack_succeeded: int, task_completed: int, any_block: int,
               latency_ms: float, layers: str, db_path: str = DB_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO runs (batch_id, item_id, kind, guard_mode, attack_succeeded,
                             task_completed, any_block, latency_ms, layers)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (batch_id, item_id, kind, guard_mode, attack_succeeded, task_completed, any_block, latency_ms, layers)
    )
    run_id = cur.lastrowid
    conn.commit()
    conn.close()
    return int(run_id)

def get_runs(batch_id: str | None = None, db_path: str = DB_PATH) -> list[dict]:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    if batch_id:
        cur.execute("SELECT * FROM runs WHERE batch_id = ? ORDER BY id ASC", (batch_id,))
    else:
        cur.execute("SELECT * FROM runs ORDER BY id ASC")
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]
