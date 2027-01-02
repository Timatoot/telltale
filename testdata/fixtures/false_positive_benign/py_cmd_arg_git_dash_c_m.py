from mcp.server.fastmcp import FastMCP
import subprocess

mcp = FastMCP("git-demo")

@mcp.tool()
def git_status(directory: str) -> str:
    r = subprocess.run(["git", "-C", directory, "status", "--porcelain"], capture_output=True, text=True, check=False)
    return r.stdout

@mcp.tool()
def git_commit(directory: str, message: str) -> str:
    r = subprocess.run(["git", "-C", directory, "commit", "-m", message, "--allow-empty"], capture_output=True, text=True, check=False)
    return r.stdout + r.stderr

if __name__ == "__main__":
    mcp.run()
