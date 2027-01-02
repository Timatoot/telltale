import asyncio

from mcp.server import Server
from mcp.server.stdio import stdio_server

import handlers

server = Server('file-server')

server.list_tools()(handlers.list_tools)
server.call_tool()(handlers.call_tool)


async def main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == '__main__':
    asyncio.run(main())
