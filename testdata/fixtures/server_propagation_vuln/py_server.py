from mcp.server.fastmcp import FastMCP

mcp = FastMCP("v6-py-shared")


def create_py_server():
    return FastMCP("v6-py-factory")
