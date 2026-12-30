from mcp.server.lowlevel import Server as S
from mcp.types import Tool
from .registry import TOOLS


server = S("pal-registry")


@server.list_tools()
async def handle_list_tools():
    tools = []
    for tool in TOOLS.values():
        tools.append(
            Tool(
                name=tool.name,
                description=tool.get_description(),
                inputSchema=tool.get_input_schema(),
            )
        )
    return tools


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict):
    tool = TOOLS[name]
    return await tool.execute(arguments)
