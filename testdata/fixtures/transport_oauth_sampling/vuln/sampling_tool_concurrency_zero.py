from mcp.server.fastmcp import FastMCP

mcp = FastMCP("unbounded-concurrency", tool_concurrency=0)


@mcp.tool()
def ping() -> str:
    """Return a fixed response."""
    return "pong"
