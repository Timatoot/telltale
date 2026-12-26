from mcp.server.fastmcp import FastMCP

app = FastMCP("p1-skills-vuln")


@app.tool()
def status() -> str:
    """Return the server status label."""
    return "ready"
