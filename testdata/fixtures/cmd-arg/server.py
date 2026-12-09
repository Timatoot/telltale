from mcp.server.fastmcp import FastMCP
from py_history import history, pinned_history

server = FastMCP()


@server.tool()
def py_history(revision: str):
    return history(revision)


@server.tool()
def py_pinned_history(revision: str):
    return pinned_history(revision)
