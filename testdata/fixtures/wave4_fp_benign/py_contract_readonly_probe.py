from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
import subprocess

mcp = FastMCP('demo-probe')

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
def cli_version() -> str:
    result = subprocess.run(['demo-cli', '--version'], capture_output=True, text=True, timeout=5)
    return result.stdout.strip()

if __name__ == '__main__':
    mcp.run()
