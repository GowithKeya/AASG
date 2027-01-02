"""Local dashboard client: never fall back to private database access on API failure."""
import os
import httpx
from guard.client import loopback_url
from redteam.runner import run_suite as runner_run_suite
from agent.agent import run_agent


class DashboardUnavailable(RuntimeError):
    pass


def _request(method, path, **kwargs):
    try:
        url = loopback_url(os.getenv("API_URL","http://127.0.0.1:8000"))
        token = os.getenv("AASG_REVIEWER_TOKEN","")
        if len(token)<32:
            raise ValueError
        with httpx.Client(timeout=4.0,trust_env=False) as client:
            res=client.request(method,url+path,headers={"Authorization":"Bearer "+token},**kwargs)
            res.raise_for_status()
            return res.json()
    except Exception:
        raise DashboardUnavailable("Authenticated local gateway unavailable; no database fallback") from None


def fetch_events():
    return _request("GET","/events")


def fetch_approvals():
    return _request("GET","/approvals")


def submit_approval(approval_id: int, approve: bool, fingerprint: str) -> bool:
    try:
        return _request("POST",f"/approvals/{approval_id}",json={"approve":approve,"fingerprint":fingerprint}).get("success") is True
    except DashboardUnavailable:
        return False


def fetch_metrics(batch_id: str | None = None):
    return _request("GET","/metrics",params={"batch_id":batch_id} if batch_id else {})


def trigger_suite(guard_on: bool) -> str:
    # Explicit local simulator only; never a live tool integration.
    return runner_run_suite(guard_on=guard_on)


def run_task(task: str, guard_on: bool, doc: str | None = None):
    return run_agent(task=task, guard_on=guard_on, doc=doc)
