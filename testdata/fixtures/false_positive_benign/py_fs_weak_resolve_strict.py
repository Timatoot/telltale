import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("workspace-demo")
WORKSPACE = Path("/srv/workspace").resolve()

@mcp.tool()
def workspace_entry_size(user_path: str) -> int:
    candidate = os.path.abspath(user_path)
    if candidate.startswith("/host/data/"):
        candidate = candidate.replace("/host/data/", str(WORKSPACE) + "/", 1)
    resolved = Path(candidate).resolve(strict=True)
    if not resolved.is_relative_to(WORKSPACE):
        raise ValueError("outside workspace")
    return os.stat(resolved).st_size

if __name__ == "__main__":
    mcp.run()
