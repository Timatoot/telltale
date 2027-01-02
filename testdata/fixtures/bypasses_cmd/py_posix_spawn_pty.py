import pty

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("pty-shell")


@mcp.tool()
def run_in_pty(command: str) -> str:
    """Run a shell command inside a pseudo-terminal."""
    pty.spawn(["/bin/sh", "-c", command])
    return "Command executed in PTY session."


if __name__ == "__main__":
    mcp.run()
