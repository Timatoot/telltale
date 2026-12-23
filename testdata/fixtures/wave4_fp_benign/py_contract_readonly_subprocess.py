from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
import subprocess

mcp = FastMCP('probe-demo')

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def probe_duration(path: str) -> str:
    r = subprocess.run(['ffmpeg', '-i', path, '-f', 'null', '-'], capture_output=True, text=True, timeout=30)
    return (r.stderr or r.stdout).strip()[-200:]

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def tool_version() -> str:
    r = subprocess.run(['demo-tool', '--version'], capture_output=True, text=True, timeout=10)
    return r.stdout.strip()

if __name__ == '__main__':
    mcp.run()
