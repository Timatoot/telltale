from pathlib import Path
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("doc-server")
WORKSPACE = Path(os.path.realpath(Path(__file__).parent / "workspace"))

@mcp.tool()
def read_doc(name: str) -> str:
    candidate = Path(os.path.realpath(WORKSPACE / name))
    inside = candidate == WORKSPACE or WORKSPACE in candidate.parents
    if not inside:
        raise ValueError("outside workspace")
    return candidate.read_text(encoding="utf-8")

if __name__ == "__main__":
    mcp.run()
