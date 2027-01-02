"""Official MCP SDK client tests the actual local subprocess and HTTP enforcement."""
import asyncio
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def test_real_stdio_fixture_through_authenticated_gateway(tmp_path):
    source = Path(__file__).resolve().parent.parent
    agent, reviewer, key = [secrets.token_urlsafe(32) for _ in range(3)]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    url=f"http://127.0.0.1:{port}"
    # Use isolated fixture credentials and DB, never actual account secrets.
    env={"PATH":os.environ.get("PATH",""),"PYTHONPATH":str(source),
         "DB_PATH":str(tmp_path/"gateway.db"),"LLM_PROVIDER":"mock","AASG_AGENT_TOKEN":agent,
         "AASG_REVIEWER_TOKEN":reviewer,"AASG_BINDING_KEY":key}
    # Preserve required Windows environment for a subprocess when run by the owner.
    for name in ("SystemRoot","SYSTEMROOT","WINDIR","TEMP","TMP","HOME","USERPROFILE","APPDATA","LOCALAPPDATA"):
        if os.environ.get(name):
            env[name]=os.environ[name]
    proc=subprocess.Popen([sys.executable,"-m","uvicorn","guard.api:app","--host","127.0.0.1",
                           "--port",str(port),"--log-level","warning","--no-access-log"],
                          cwd=source,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def output(result):
        assert not result.isError
        if result.structuredContent:
            return result.structuredContent
        return json.loads(result.content[0].text)
    async def run(token, allowed):
        args=StdioServerParameters(command=sys.executable,args=["-m","guard.mcp_stdio"],
             cwd=str(source),env={**{k:v for k,v in env.items() if k not in {"AASG_REVIEWER_TOKEN","AASG_BINDING_KEY"}},
                                  "AASG_AGENT_TOKEN":token,"AASG_GATEWAY_URL":url})
        async with stdio_client(args) as (read,write):
            async with ClientSession(read,write) as session:
                initialized=await session.initialize()
                assert initialized.serverInfo.name=="AASG Local Security Gateway"
                listed=await session.list_tools()
                assert {t.name for t in listed.tools}=={"read_fixture","search_fixture"}
                first=output(await session.call_tool("read_fixture",{"name":"welcome"}))
                assert first["executed"] is allowed
                assert first["verdict"]==("ALLOW" if allowed else "BLOCK")
                second=output(await session.call_tool("search_fixture",{"query":"Alpha"}))
                assert second["executed"] is allowed
                if allowed:
                    assert "Example project Alpha" in second["output"]
    try:
        with httpx.Client(timeout=.5,trust_env=False) as client:
            for _ in range(100):
                try:
                    if client.get(url+"/").status_code==200:break
                except httpx.HTTPError:pass
                assert proc.poll() is None
                time.sleep(.1)
            else:raise AssertionError("Local gateway unavailable")
        asyncio.run(run(agent,True))
        asyncio.run(run("wrong-token-"+secrets.token_urlsafe(32),False))
        with httpx.Client(timeout=2,trust_env=False,headers={"Authorization":"Bearer "+reviewer}) as client:
            events=client.get(url+"/events").json()
            assert sum(e["type"]=="tool_call" for e in events)==2
            assert sum(e["type"]=="result" for e in events)==2
            verification=client.get(url+"/audit/verify").json()
            assert verification["valid"] and verification["verified_entries"]>=5
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=5)
