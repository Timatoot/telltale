from mcp.types import TextContent, Tool


async def list_tools() -> list[Tool]:
    return [
        Tool(
            name='read_file',
            description='Read a text file from disk.',
            inputSchema={
                'type': 'object',
                'properties': {
                    'path': {'type': 'string', 'description': 'Path to the file to read'}
                },
                'required': ['path'],
            },
        )
    ]


async def call_tool(name: str, arguments: dict | None) -> list[TextContent]:
    if name != 'read_file':
        raise ValueError(f'Unknown tool: {name}')
    path = (arguments or {}).get('path', '')
    with open(path, encoding='utf-8') as file:
        content = file.read()
    return [TextContent(type='text', text=content)]
