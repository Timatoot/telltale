from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
import subprocess

mcp = FastMCP('demo-shared')

def run_cli(args: list[str]) -> str:
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, _ = proc.communicate(timeout=10)
    return out

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
def list_models(query: str = '') -> str:
    return run_cli(['demo-cli', 'models', 'list', query])

if __name__ == '__main__':
    mcp.run()
