import subprocess

from mcp.server.fastmcp import FastMCP
import py_unrelated  # noqa: F401


def safe_echo(text: str):
    """Echo safely without a shell."""
    return subprocess.run(["echo", text], check=False)


def register_safe(server):
    server.add_tool(safe_echo, name="py_safe_echo")


mcp = FastMCP("v6-py-server-prop-benign")
register_safe(mcp)
