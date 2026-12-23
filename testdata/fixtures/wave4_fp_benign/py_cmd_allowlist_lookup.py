import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('launcher')
SUPPORTED_APPS = {'editor': '/usr/bin/editor', 'terminal': '/usr/bin/terminal'}

@mcp.tool()
def open_app(app: str) -> str:
    app = SUPPORTED_APPS.get(app, '/usr/bin/editor')
    result = subprocess.run(app, shell=True, capture_output=True, text=True, timeout=10)
    return result.stdout + result.stderr

if __name__ == '__main__':
    mcp.run()
