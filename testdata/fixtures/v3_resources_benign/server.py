from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.resource("file://{path}")
def read_file(path: str):
    root = Path("/workspace").resolve()
    target = (root / path).resolve()
    if target.is_relative_to(root):
        return target.read_text()
