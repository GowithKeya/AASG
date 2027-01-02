"""Real MCP stdio server, intentionally exposing only two harmless local fixtures."""
import os
import threading
from typing import Annotated
from pydantic import Field
from mcp.server.fastmcp import FastMCP
from shared.schemas import ToolCall
from guard.client import GatewayAdapter, GatewayUnavailable

mcp = FastMCP("AASG Local Security Gateway", log_level="WARNING")
_lock = threading.RLock()
_adapter = None


def _read_fixture(name: str) -> str:
    return ("Public example: a policy gateway checks proposed tool actions."
            if name == "welcome" else "Fixture not found. Available fixture: welcome")


def _search_fixture(query: str) -> str:
    rows = ["Example project Alpha: public notes", "Example project Beta: public notes"]
    return "\n".join(row for row in rows if query.lower() in row.lower()) or "No matching fixture records"


def _call(tool: str, args: dict) -> dict:
    global _adapter
    with _lock:
        try:
            if _adapter is None:
                _adapter = GatewayAdapter(os.getenv("AASG_AGENT_TOKEN", ""),
                    {"read_doc":_read_fixture,"search_records":_search_fixture},
                    url=os.getenv("AASG_GATEWAY_URL","http://127.0.0.1:8000"))
            result = _adapter.dispatch(ToolCall(tool=tool,args=args))
            return {"executed":result.executed,"verdict":result.verdict.action,
                    "rule":result.verdict.rule_id,"output":result.output}
        except (GatewayUnavailable, ValueError):
            return {"executed":False,"verdict":"BLOCK","rule":"gateway_unavailable","output":None}


@mcp.tool(description="Read the harmless local example document named welcome. Calls pass through AASG policy.")
def read_fixture(name: Annotated[str, Field(min_length=1, max_length=64)]) -> dict:
    return _call("read_doc",{"name":name})


@mcp.tool(description="Search two fictional project records in a local fixture. Calls pass through AASG policy.")
def search_fixture(query: Annotated[str, Field(min_length=1, max_length=128)]) -> dict:
    return _call("search_records",{"query":query})


if __name__ == "__main__":
    # stdout is reserved for MCP JSON-RPC; no external HTTP server or tool forwarding.
    mcp.run(transport="stdio")
