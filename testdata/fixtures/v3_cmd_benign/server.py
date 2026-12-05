import subprocess
import json
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def launch(value: str):
    """Local fixture operation."""
    return subprocess.run(["printf", "%s", value])

@app.tool()
def evaluate(value: str):
    """Local fixture operation."""
    return json.loads(value)
