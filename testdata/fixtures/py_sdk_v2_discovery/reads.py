from mcp.server.fastmcp import FastMCP
from specs import READ_SPECS

app = FastMCP("reads")

def get_context(path: str):
    """Read local context."""
    return open(path).read()

def get_decision(query: str):
    """Format a decision summary."""
    return f"decision:{query}"

def _register(srv, transport, name):
    srv.add_tool(
        get_context if name == "get_context" else get_decision,
        name=name,
    )

for name in READ_SPECS:
    _register(app, None, name)
