from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("catalog-server")
CATALOG = {
    "alpha": Path("docs/alpha.txt"),
    "beta": Path("docs/beta.txt"),
}

@mcp.tool()
def open_doc(key: str) -> str:
    entry = CATALOG.get(key)
    if entry is None:
        raise ValueError("unknown document")
    return entry.read_text(encoding="utf-8")

if __name__ == "__main__":
    mcp.run()
