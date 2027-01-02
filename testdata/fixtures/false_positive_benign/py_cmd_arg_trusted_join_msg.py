from mcp.server.fastmcp import FastMCP
import os, subprocess, tempfile, time

mcp = FastMCP("git-demo")

@mcp.tool()
def snapshot(folder: str, message: str) -> str:
    work_dir = os.path.join(tempfile.mkdtemp(prefix="work-"), folder.lstrip("/"))
    r = subprocess.run(["git", "-C", work_dir, "commit", "-m", f"snapshot: {message}", "--allow-empty"], capture_output=True, text=True, check=False)
    return r.stdout + r.stderr

@mcp.tool()
def make_branch(folder: str) -> str:
    work_dir = os.path.join(tempfile.mkdtemp(prefix="work-"), folder.lstrip("/"))
    branch_name = f"automated_{int(time.time())}"
    r = subprocess.run(["git", "-C", work_dir, "checkout", "-b", branch_name], capture_output=True, text=True, check=False)
    return r.stdout + r.stderr

if __name__ == "__main__":
    mcp.run()
