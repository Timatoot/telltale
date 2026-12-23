import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('git-tools')


@mcp.tool()
def git_log(user_ref: str) -> str:
    command = ['git', 'log', user_ref]
    result = subprocess.run(command, shell=False, capture_output=True, text=True, timeout=10)
    return result.stdout.strip()


if __name__ == '__main__':
    mcp.run()
