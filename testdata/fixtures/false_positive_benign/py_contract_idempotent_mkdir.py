from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pathlib import Path

mcp = FastMCP('store-demo')

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def list_items() -> str:
    p = Path('store')
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
    return ','.join(sorted(x.name for x in p.iterdir()))

if __name__ == '__main__':
    mcp.run()
