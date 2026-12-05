from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.resource("file://{path}")
def read_file(path: str):
    return Path(path).read_text()
