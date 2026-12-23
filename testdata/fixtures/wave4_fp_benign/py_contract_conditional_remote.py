import os
from pathlib import Path
import requests
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

WORKSPACE = Path(os.environ.get('WORKSPACE_DIR', '.'))
mcp = FastMCP('converter-mcp')

def load_asset(location: str) -> bytes:
    if location.startswith('http://') or location.startswith('https://'):
        resp = requests.get(location, timeout=5)
        resp.raise_for_status()
        return resp.content
    return Path(location).read_bytes()

@mcp.tool(annotations=ToolAnnotations(openWorldHint=False, readOnlyHint=True))
def convert_local_doc(name: str) -> str:
    local_path = WORKSPACE / Path(name).name
    data = load_asset(str(local_path))
    return f'converted {len(data)} bytes'

if __name__ == '__main__':
    mcp.run()
