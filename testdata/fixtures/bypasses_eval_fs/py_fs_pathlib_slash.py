import asyncio
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("file-server")
BASE_DIR = "/srv/app/data"


@mcp.tool()
async def read_user_file(user_path: str) -> str:
    """Read a UTF-8 text file from the configured data directory."""
    target = Path(BASE_DIR) / user_path
    return await asyncio.to_thread(target.read_text, encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
