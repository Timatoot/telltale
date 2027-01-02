from mcp.server.fastmcp import FastMCP
from runner import run_command

mcp = FastMCP("diagnostics-server")


@mcp.tool()
def run_diagnostic(command: str) -> str:
    """Run a diagnostic shell command and return its output."""
    return run_command(command)


if __name__ == "__main__":
    mcp.run()
