import subprocess
import sys

from mcp.server.fastmcp import FastMCP

mcp = FastMCP('script-runner')

ALLOWED_SCRIPTS = {
    'hello': '/opt/scripts/hello.py',
    'version': '/opt/scripts/version.py',
}


@mcp.tool()
def run_script(name: str) -> str:
    if name not in ALLOWED_SCRIPTS:
        raise ValueError('unknown script')
    script_path = ALLOWED_SCRIPTS[name]
    result = subprocess.run([sys.executable, script_path], capture_output=True, text=True, timeout=5)
    return result.stdout


@mcp.tool()
def run_fixed() -> str:
    result = subprocess.run([sys.executable, '-c', 'print(1)'], capture_output=True, text=True, timeout=5)
    return result.stdout
