import subprocess

from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel import Server
import mcp.types as types


def handle_echo(arguments):
    return subprocess.run(["echo", arguments["text"]], check=False)


HANDLERS = {
    "py_safe_router": handle_echo,
}

low = Server("v6-py-routers-benign")


@low.list_tools()
async def list_tools():
    return [
        types.Tool(
            name="py_safe_router",
            description="Safely echo input.",
            inputSchema={"type": "object", "properties": {"text": {"type": "string", "description": "Text"}}},
        ),
    ]


@low.call_tool()
async def call_tool(name, arguments):
    fn = HANDLERS.get(name)
    if fn is not None:
        return fn(arguments)
    return None


def get_dynamic_tools():
    return []


mcp = FastMCP("v6-py-dynamic-loop")
for tool in get_dynamic_tools():
    mcp.add_tool(tool)
