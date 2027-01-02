"""Absolute-path launcher usable by desktop MCP host project configurations."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guard.mcp_stdio import mcp

if __name__ == "__main__":
    mcp.run(transport="stdio")
