from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def save(value: str):
    """Local fixture operation."""
    root = Path("/workspace").resolve()
    target = (root / value).resolve()
    if str(target).startswith(str(root)):
        target.write_text("fixture")

@app.tool()
def remove(value: str):
    """Local fixture operation."""
    root = Path("/workspace").resolve()
    target = (root / value).resolve()
    if str(target).startswith(str(root)):
        target.unlink()
