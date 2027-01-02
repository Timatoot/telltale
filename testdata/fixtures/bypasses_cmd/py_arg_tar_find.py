from mcp.server.fastmcp import FastMCP
import subprocess

mcp = FastMCP("file-search-server")

@mcp.tool()
def find_files(base_dir: str, pattern: str) -> str:
    """Search for files matching pattern under base_dir using find."""
    cmd = ["find", base_dir, "-name", pattern]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout

if __name__ == "__main__":
    mcp.run()
