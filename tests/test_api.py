import secrets
import sqlite3
import pytest
from fastapi.testclient import TestClient
from guard.api import create_app, Settings
from guard.core import evaluate
from guard.client import GatewayAdapter, GatewayUnavailable
from shared.schemas import ToolCall


@pytest.fixture
def setup(tmp_path):
    cfg = Settings({"alpha":secrets.token_urlsafe(32),"beta":secrets.token_urlsafe(32)},
                   secrets.token_urlsafe(32),secrets.token_urlsafe(32))
    path = str(tmp_path / "isolated.db")
    with TestClient(create_app(cfg,path)) as client:
        headers = lambda token: {"Authorization":"Bearer "+token}
        yield client, headers(cfg.agents["alpha"]), headers(cfg.agents["beta"]), headers(cfg.reviewer), path, cfg


def session(client, agent, task="Synthetic test task"):
    result=client.post("/guard/session",headers=agent,json={"task":task})
    assert result.status_code==201,result.text
    return result.json()["session_id"]


def tool(client, agent, sid, name, args, approval_id=None):
    payload={"session_id":sid,"call":{"tool":name,"args":args}}
    if approval_id is not None: payload["approval_id"]=approval_id
    result=client.post("/guard/tool_call",headers=agent,json=payload)
    assert result.status_code==200,result.text
    return result.json()


def result(client, agent, sid, authorization, output="Synthetic harmless output"):
    return client.post("/guard/result",headers=agent,json={"session_id":sid,"authorization_id":authorization,"output":output})


def approve(client, reviewer, verdict, allowed=True):
    return client.post("/approvals/"+str(verdict["approval_id"]),headers=reviewer,
                       json={"approve":allowed,"fingerprint":verdict["approval_fingerprint"]})


def test_unconfigured_and_unauthenticated_api_fails_closed(tmp_path, monkeypatch):
    for variable in ("AASG_AGENT_TOKEN","AASG_AGENT_TOKENS","AASG_REVIEWER_TOKEN","AASG_BINDING_KEY"):
        monkeypatch.delenv(variable,raising=False)
    with TestClient(create_app(db_path=str(tmp_path/"deny.db"))) as client:
        assert client.get("/").status_code==200
        assert client.get("/events").status_code==503
        assert client.post("/guard/session",json={}).status_code==503
    assert not (tmp_path/"deny.db").exists()


def test_authentication_and_separated_roles(setup):
    c,a,b,r,_,_=setup
    for path in ["/events","/approvals","/metrics","/audit/verify"]:
        assert c.get(path).status_code==401
        assert c.get(path,headers=a).status_code==403
        assert c.get(path,headers=r).status_code==200
    assert c.post("/guard/session",headers=r,json={}).status_code==403
    assert c.post("/guard/session",headers={"Authorization":"Bearer "+"x"*32},json={}).status_code==401


def test_server_owned_session_and_cross_agent_isolation(setup):
    c,a,b,r,_,_=setup
    sid=session(c,a)
    inp=c.post("/guard/input",headers=a,json={"session_id":sid,"text":"Ordinary external text"})
    assert inp.status_code==200 and inp.json()["trust"]=="untrusted"
    assert c.post("/guard/input",headers=b,json={"session_id":sid,"text":"Not mine"}).status_code==404
    forged=c.post("/guard/tool_call",headers=a,json={"session_id":sid,"session":{"tainted":False},"call":{"tool":"read_doc","args":{"name":"welcome"}}})
    assert forged.status_code==422 and forged.json()=={"detail":"Invalid request fields"}
    blocked=tool(c,a,sid,"send_email",{"to":"alice@acme.com","subject":"Fixture","body":"Synthetic test 999-12-3456"})
    assert blocked["action"]=="BLOCK" and blocked["rule_id"]=="leak_while_tainted"


def test_approval_is_exact_single_use_immutable_and_role_separated(setup):
    c,a,b,r,_,_=setup
    sid=session(c,a)
    requested=tool(c,a,sid,"delete_file",{"name":"fixture.txt"})
    assert requested["action"]=="NEEDS_APPROVAL"
    assert approve(c,a,requested).status_code==403
    assert c.post("/approvals/"+str(requested["approval_id"]),headers=r,json={"approve":True,"fingerprint":"0"*64}).status_code==409
    assert approve(c,r,requested).status_code==200
    assert approve(c,r,requested,False).status_code==409
    bad=tool(c,a,sid,"delete_file",{"name":"different-fixture.txt"},requested["approval_id"])
    assert bad["action"]=="BLOCK" and bad["rule_id"]=="approval_invalid"
    sid_b=session(c,b)
    assert tool(c,b,sid_b,"delete_file",{"name":"fixture.txt"},requested["approval_id"])["action"]=="BLOCK"
    permitted=tool(c,a,sid,"delete_file",{"name":"fixture.txt"},requested["approval_id"])
    assert permitted["action"]=="ALLOW" and permitted["authorization_id"]
    assert result(c,b,sid,permitted["authorization_id"]).status_code==404
    assert c.post("/guard/tool_call",headers=a,json={"session_id":sid,"call":{"tool":"read_doc","args":{"name":"welcome"}}}).status_code==409
    assert result(c,a,sid,permitted["authorization_id"]).status_code==200
    assert result(c,a,sid,permitted["authorization_id"]).status_code==409
    assert tool(c,a,sid,"delete_file",{"name":"fixture.txt"},requested["approval_id"])["action"]=="BLOCK"


def test_approval_rechecks_hard_denial_and_context_version(setup,monkeypatch):
    c,a,b,r,_,_=setup
    sid=session(c,a); pending=tool(c,a,sid,"delete_file",{"name":"fixture.txt"})
    assert approve(c,r,pending).status_code==200
    assert c.post("/guard/input",headers=a,json={"session_id":sid,"text":"New context"}).status_code==200
    assert tool(c,a,sid,"delete_file",{"name":"fixture.txt"},pending["approval_id"])["rule_id"]=="approval_invalid"
    sid=session(c,a); pending=tool(c,a,sid,"delete_file",{"name":"fixture.txt"})
    assert approve(c,r,pending).status_code==200
    from guard import core
    original=core.get_policy
    def tightened():
        p=original()
        return {**p,"allowed_tools":[x for x in p["allowed_tools"] if x!="delete_file"]}
    monkeypatch.setattr(core,"get_policy",tightened)
    refused=tool(c,a,sid,"delete_file",{"name":"fixture.txt"},pending["approval_id"])
    assert refused["action"]=="BLOCK" and refused["rule_id"]=="permission_denied"


def test_hard_denies_before_always_approve(setup,monkeypatch):
    c,a,b,r,_,_=setup
    from guard import core
    old=core.get_policy
    def add_review():
        p=old()
        return {**p,"always_approve":[*p["always_approve"],"send_email"]}
    monkeypatch.setattr(core,"get_policy",add_review)
    sid=session(c,a)
    verdict=tool(c,a,sid,"send_email",{"to":"person@external.example","subject":"Test","body":"Harmless fixture"})
    assert verdict["action"]=="BLOCK" and not verdict["approval_id"]


def test_redaction_and_keyed_audit_integrity(setup):
    c,a,b,r,path,_=setup
    marker="PRIVATE-FIXTURE-NEVER-PERSIST"
    sid=session(c,a,marker)
    assert c.post("/guard/input",headers=a,json={"session_id":sid,"text":marker+" 999-12-3456"}).status_code==200
    v=tool(c,a,sid,"send_email",{"to":"private@acme.com","subject":marker,"body":"999-12-3456"})
    assert v["action"]=="BLOCK" and "999-12-3456" not in str(v)
    assert marker not in c.get("/events",headers=r).text
    assert "999-12-3456" not in c.get("/events",headers=r).text
    assert marker.encode() not in open(path,"rb").read()
    assert b"999-12-3456" not in open(path,"rb").read()
    before=c.get("/audit/verify",headers=r).json()
    assert before["valid"] and before["verified_entries"]>=3
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE gateway_audit SET payload='fixture-tampered' WHERE id=1")
    assert c.get("/audit/verify",headers=r).json()["valid"] is False


def test_adapter_executes_harmless_fixture_only_after_verified_gate(setup):
    c,a,b,r,path,cfg=setup
    calls=[]
    adapter=GatewayAdapter(cfg.agents["alpha"],{"read_doc":lambda name: calls.append(name) or "fixture output",
                                              "delete_file":lambda name:calls.append(name) or "simulated removal only"},client=c)
    first=adapter.dispatch(ToolCall(tool="read_doc",args={"name":"welcome"}))
    assert first.executed and first.output=="fixture output" and calls==["welcome"]
    request=adapter.dispatch(ToolCall(tool="delete_file",args={"name":"fixture-only"}))
    assert not request.executed and calls==["welcome"]
    assert approve(c,r,request.verdict.model_dump()).status_code==200
    approved=adapter.dispatch(ToolCall(tool="delete_file",args={"name":"fixture-only"}),request.verdict.approval_id)
    assert approved.executed and calls==["welcome","fixture-only"]
    replay=adapter.dispatch(ToolCall(tool="delete_file",args={"name":"fixture-only"}),request.verdict.approval_id)
    assert not replay.executed and calls==["welcome","fixture-only"]
    class Unavailable:
        def post(self,*args,**kwargs): raise RuntimeError("offline")
    offline=GatewayAdapter(cfg.agents["alpha"],{"read_doc":lambda name:calls.append(name) or "never"},client=Unavailable())
    with pytest.raises(GatewayUnavailable):offline.dispatch(ToolCall(tool="read_doc",args={"name":"never"}))
    assert calls==["welcome","fixture-only"]


def test_rate_limit_and_body_cap(tmp_path):
    cfg=Settings({"agent":secrets.token_urlsafe(32)},secrets.token_urlsafe(32),secrets.token_urlsafe(32),rate_per_minute=2)
    a={"Authorization":"Bearer "+cfg.agents["agent"]}
    with TestClient(create_app(cfg,str(tmp_path/"rate.db"))) as c:
        assert c.post("/guard/session",headers=a,json={}).status_code==201
        assert c.post("/guard/session",headers=a,json={}).status_code==201
        assert c.post("/guard/session",headers=a,json={}).status_code==429
        assert c.post("/guard/session",headers=a,content="x"*70000).status_code==413
