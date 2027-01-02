from mcp.server.fastmcp import FastMCP

app = FastMCP("p1-skills-benign")


@app.tool()
def summarize() -> str:
    """Return a short summary for the caller."""
    return "summary"
