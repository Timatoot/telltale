from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

app = FastMCP("nauro")

def _spec_kwargs(name):
    return {
        "title": "Local context",
        "description": "Read local context data.",
        "annotations": ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False),
    }

@app.tool(**_spec_kwargs("get_context"))
def get_context(path: str):
    """Read local context."""
    return open(path).read()

@app.tool(**_spec_kwargs("get_ping"))
def get_ping(value: str):
    """Echo a supplied value."""
    return f"ping:{value}"
