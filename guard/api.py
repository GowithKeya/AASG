"""Authenticated loopback API. Public deployment remains the static index only."""
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
import hmac
import json
import os
import re
import sqlite3
import time
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from shared.config import DB_PATH
from shared.db import get_joined_events, get_pending_approvals
from shared.schemas import Chunk, ToolCall, Verdict
from guard.gateway import Gateway, GatewayError
from redteam.metrics import compute_metrics

INDEX_PATH = Path(__file__).resolve().parent.parent / "index.html"
BEARER = HTTPBearer(auto_error=False)
MAX_BODY = 65536
MAX_TEXT = 16000
_NAME = re.compile(r"[a-zA-Z0-9_-]{1,40}\Z", re.ASCII)


def _secret(value) -> bool:
    return isinstance(value, str) and 32 <= len(value) <= 256 and value.isascii() and not any(c.isspace() for c in value)


@dataclass(frozen=True)
class Settings:
    agents: dict[str, str]
    reviewer: str
    binding_key: str
    rate_per_minute: int = 120

    def valid(self) -> bool:
        return (
            isinstance(self.agents, dict) and 1 <= len(self.agents) <= 32
            and all(isinstance(n, str) and _NAME.fullmatch(n) and _secret(t) for n, t in self.agents.items())
            and _secret(self.reviewer) and _secret(self.binding_key)
            and len(set(self.agents.values()) | {self.reviewer, self.binding_key}) == len(self.agents) + 2
            and isinstance(self.rate_per_minute, int) and 1 <= self.rate_per_minute <= 600
        )

    @classmethod
    def from_env(cls):
        try:
            raw = os.getenv("AASG_AGENT_TOKENS")
            agents = json.loads(raw) if raw else {"local-agent": os.getenv("AASG_AGENT_TOKEN", "")}
            settings = cls(agents=agents, reviewer=os.getenv("AASG_REVIEWER_TOKEN", ""),
                           binding_key=os.getenv("AASG_BINDING_KEY", ""),
                           rate_per_minute=int(os.getenv("AASG_REQUESTS_PER_MINUTE", "120")))
            return settings if settings.valid() else None
        except (TypeError, ValueError, AttributeError):
            return None


class BodyLimit:
    """Bound request bytes before JSON parsing, even without a Content-Length header."""
    def __init__(self, app, limit=MAX_BODY):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            return await self.app(scope, receive, send)
        messages, length = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            length += len(message.get("body", b""))
            if length > self.limit:
                return await JSONResponse({"detail": "Request too large"}, status_code=413)(scope, receive, send)
            messages.append(message)
            if not message.get("more_body", False):
                break
        iterator = iter(messages)
        async def replay():
            try:
                return next(iterator)
            except StopIteration:
                return await receive()
        return await self.app(scope, replay, send)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class NewSession(StrictModel):
    task: str = Field(default="", max_length=4096)


class SessionRequest(StrictModel):
    session_id: str = Field(pattern=r"^gw_[a-f0-9]{32}$")


class GuardInputRequest(SessionRequest):
    text: str = Field(min_length=1, max_length=MAX_TEXT)


class GuardToolCallRequest(SessionRequest):
    call: ToolCall
    approval_id: int | None = Field(default=None, ge=1, le=9223372036854775807)


class GuardResultRequest(SessionRequest):
    authorization_id: str = Field(pattern=r"^auth_[a-f0-9]{32}$")
    output: str = Field(max_length=MAX_TEXT)


class ApprovalRequest(StrictModel):
    approve: bool
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


def create_app(settings: Settings | None = None, db_path: str = DB_PATH) -> FastAPI:
    settings = settings or Settings.from_env()
    if settings is not None and not settings.valid():
        settings = None
    gateway = Gateway(db_path, settings.binding_key.encode()) if settings else None
    app = FastAPI(title="Agent Firewall local API")
    app.add_middleware(BodyLimit)
    lock = Lock()
    calls = defaultdict(deque)

    def authenticate(role: str, auth: HTTPAuthorizationCredentials | None) -> str:
        if settings is None or gateway is None:
            raise HTTPException(503, "Gateway credentials are not configured")
        if auth is None or auth.scheme.lower() != "bearer" or not _secret(auth.credentials):
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate":"Bearer"})
        token = auth.credentials
        principal = None
        for name, configured in settings.agents.items():
            if hmac.compare_digest(token, configured):
                principal = ("agent", name)
        if hmac.compare_digest(token, settings.reviewer):
            principal = ("reviewer", "operator")
        if principal is None:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate":"Bearer"})
        if principal[0] != role:
            raise HTTPException(403, "Role not permitted")
        now = time.monotonic()
        with lock:
            bucket = calls[principal]
            while bucket and bucket[0] <= now - 60:
                bucket.popleft()
            if len(bucket) >= settings.rate_per_minute:
                raise HTTPException(429, "Request limit reached", headers={"Retry-After":"60"})
            bucket.append(now)
        return principal[1]

    def agent(auth: HTTPAuthorizationCredentials | None = Security(BEARER)) -> str:
        return authenticate("agent", auth)

    def reviewer(auth: HTTPAuthorizationCredentials | None = Security(BEARER)) -> str:
        return authenticate("reviewer", auth)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # FastAPI's default detailed validation response can echo request contents.
        return JSONResponse({"detail":"Invalid request fields"}, status_code=422)

    @app.exception_handler(GatewayError)
    async def gateway_error(request, exc):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status)

    @app.exception_handler(sqlite3.Error)
    async def unavailable_database(request, exc):
        return JSONResponse({"detail":"Gateway storage unavailable; no action authorized"}, status_code=503)

    @app.get("/", response_class=FileResponse)
    def serve_landing():
        if INDEX_PATH.is_file():
            return FileResponse(INDEX_PATH)
        raise HTTPException(404, "Showcase not found")

    @app.get("/events")
    def list_events(limit: int = 200, _: str = Depends(reviewer)):
        return get_joined_events(db_path=db_path, limit=limit)

    @app.get("/approvals")
    def list_approvals(_: str = Depends(reviewer)):
        return get_pending_approvals(db_path=db_path, bound_only=True)

    @app.post("/approvals/{approval_id}")
    def decide_approval(approval_id: int, req: ApprovalRequest, _: str = Depends(reviewer)):
        if not 1 <= approval_id <= 9223372036854775807:
            raise HTTPException(404,"Bound approval not found")
        return {"success":True, "id":approval_id, "status":gateway.resolve(approval_id,req.approve,req.fingerprint)}

    @app.get("/audit/verify")
    def verify_audit(_: str = Depends(reviewer)):
        return gateway.verify_audit()

    @app.get("/metrics")
    def get_metrics(batch_id: str | None = None, _: str = Depends(reviewer)):
        if batch_id is not None and not re.fullmatch(r"batch_[a-zA-Z0-9_-]{1,64}", batch_id):
            raise HTTPException(422, "Invalid batch ID")
        return compute_metrics(batch_id=batch_id, db_path=db_path)

    @app.post("/guard/session", status_code=201)
    def new_session(req: NewSession, owner: str = Depends(agent)):
        # Task text is deliberately never persisted.
        return {"session_id": gateway.create_session(owner)}

    @app.post("/guard/input", response_model=Chunk)
    def guard_input(req: GuardInputRequest, owner: str = Depends(agent)):
        return gateway.input(owner, req.session_id, req.text)

    @app.post("/guard/tool_call", response_model=Verdict)
    def guard_tool_call(req: GuardToolCallRequest, owner: str = Depends(agent)):
        return gateway.tool_call(owner, req.session_id, req.call, req.approval_id)

    @app.post("/guard/result", response_model=Chunk)
    def guard_result(req: GuardResultRequest, owner: str = Depends(agent)):
        return gateway.result(owner, req.session_id, req.authorization_id, req.output)

    return app


app = create_app()
