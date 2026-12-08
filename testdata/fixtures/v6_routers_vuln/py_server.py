from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server

from py_router import dispatch_tool
from py_tools import GROUP_A, GROUP_B, LOOP_TOOLS

low = Server("v6-py-router")


@low.list_tools()
async def list_tools():
    return [*GROUP_A, *GROUP_B]


@low.call_tool()
async def call_tool(name, arguments):
    return dispatch_tool(name, arguments)


mcp = FastMCP("v6-py-loop")
for tool in LOOP_TOOLS:
    mcp.add_tool(tool.fn, name=tool.name, description=tool.description)
