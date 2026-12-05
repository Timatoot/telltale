from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def save(value: str):
    """Local fixture operation."""
    root = Path("/workspace").resolve()
    target = (root / value).resolve()
    if target.is_relative_to(root):
        target.write_text("fixture")

@app.tool()
def remove(value: str):
    """Local fixture operation."""
    root = Path("/workspace").resolve()
    target = (root / value).resolve()
    if target.is_relative_to(root):
        target.unlink()
