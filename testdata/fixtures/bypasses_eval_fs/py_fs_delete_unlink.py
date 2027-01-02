from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("file-cleanup")

DATA_DIR = Path("/tmp/app-data")


@mcp.tool()
def delete_file(filename: str) -> str:
    """Delete a file by name from the data directory."""
    target = DATA_DIR.joinpath(filename).expanduser()
    target.unlink(missing_ok=True)
    return f"Deleted {filename}"


@mcp.tool()
def delete_temp_file(name: str) -> str:
    """Delete a temporary file by name."""
    target = Path(DATA_DIR, name).absolute()
    target.unlink(missing_ok=True)
    return f"Deleted {name}"


if __name__ == "__main__":
    mcp.run()
