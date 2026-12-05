from helper import launch
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def delegate(value: str):
    """Local fixture operation."""
    return launch(value)

@app.tool()
def fixed(value: str):
    """Local fixture operation."""
    return launch("echo fixture")
