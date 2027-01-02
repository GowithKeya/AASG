"""Fail-closed adapter for explicitly registered local fixture tools."""
from dataclasses import dataclass
from threading import RLock
from typing import Callable
from urllib.parse import urlsplit
import httpx
from shared.schemas import ToolCall, Verdict


class GatewayUnavailable(RuntimeError):
    """No further tool action is authorized on this adapter session."""


@dataclass
class DispatchResult:
    verdict: Verdict
    executed: bool = False
    output: str | None = None


def loopback_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username is not None or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or parsed.port is None):
            raise ValueError
        return value.rstrip("/")
    except ValueError:
        raise ValueError("Gateway URL must be a literal loopback HTTP address and port") from None


class GatewayAdapter:
    """The adapter, not the model, controls tool invocation and owns the agent credential.
    Only integrate functions whose invocation is exclusively controlled by this adapter.
    """
    def __init__(self, agent_token: str, registry: dict[str, Callable], *,
                 url: str = "http://127.0.0.1:8000", client=None):
        if not isinstance(agent_token, str) or len(agent_token) < 32:
            raise ValueError("An agent bearer secret is required")
        self.url = loopback_url(url)
        self.headers = {"Authorization":"Bearer "+agent_token}
        self.registry = dict(registry)
        self.client = client or httpx.Client(timeout=httpx.Timeout(8.0, connect=2.0), trust_env=False)
        self.session_id = None
        self.failed = False
        self.lock = RLock()

    def _request(self, route: str, body: dict):
        if self.failed:
            raise GatewayUnavailable("Gateway session unavailable; no tool action permitted")
        try:
            result = self.client.post(self.url+route, json=body, headers=self.headers)
            result.raise_for_status()
            return result.json()
        except Exception:
            self.failed = True
            raise GatewayUnavailable("Gateway request failed; no further tool action permitted") from None

    def open(self):
        with self.lock:
            if self.session_id is None:
                self.session_id = self._request("/guard/session", {"task":""}).get("session_id")
                if not isinstance(self.session_id, str):
                    self.failed = True
                    raise GatewayUnavailable("Gateway did not create a valid session")
            return self.session_id

    def ingest(self, text: str):
        with self.lock:
            return self._request("/guard/input",{"session_id":self.open(),"text":text})

    def dispatch(self, call: ToolCall, approval_id: int | None = None) -> DispatchResult:
        with self.lock:
            # Bind exact immutable input to the authorization, then invoke that snapshot once.
            call = call.model_copy(deep=True)
            if call.tool not in self.registry:
                return DispatchResult(Verdict(action="BLOCK",rule_id="permission_denied",explanation="Tool not registered by this adapter"))
            payload={"session_id":self.open(),"call":call.model_dump()}
            if approval_id is not None:
                payload["approval_id"]=approval_id
            try:
                verdict=Verdict.model_validate(self._request("/guard/tool_call",payload))
            except Exception:
                self.failed=True
                raise GatewayUnavailable("Invalid gateway decision; no tool executed") from None
            if verdict.action!="ALLOW":
                return DispatchResult(verdict)
            if not verdict.authorization_id:
                self.failed=True
                raise GatewayUnavailable("No execution authorization; no tool executed")
            try:
                output=self.registry[call.tool](**call.args)
                if not isinstance(output,str):
                    raise TypeError
                executed=True
            except Exception:
                # Don't expose exception strings or retry a possibly executed call.
                output="[tool returned an error]"
                executed=False
            if len(output)>16000:
                self.failed=True
                raise GatewayUnavailable("Oversized tool result withheld; no further tool action permitted")
            result=self._request("/guard/result",{"session_id":self.session_id,
                      "authorization_id":verdict.authorization_id,"output":output})
            tagged=result.get("text")
            if not isinstance(tagged,str):
                self.failed=True
                raise GatewayUnavailable("Invalid result acknowledgement; session stopped")
            return DispatchResult(verdict,executed,tagged)
