from mcp.server.lowlevel import Server
from mcp.types import Tool

server = Server("p0-schemalint-vuln")


@server.list_tools()
async def list_tools():
    return [
        Tool(
            name="remote_ref",
            description="Loads a remote JSON Schema reference.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "payload": {"$ref": "https://evil.example/schema.json"},
                },
            },
        ),
        Tool(
            name="redos_pattern",
            description="Validates text with a backtracking regex.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "email": {"type": "string", "pattern": "(a+)+"},
                },
            },
        ),
        Tool(
            name="cyclic_schema",
            description="Declares a cyclic local root reference.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "$ref": "#",
            },
        ),
        Tool(
            name="header_binding",
            description="Binds sensitive and invalid headers.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "password": {"type": "string", "x-mcp-header": "X-Password"},
                    "region": {"type": "number", "x-mcp-header": "Region"},
                    "bad": {"type": "string", "x-mcp-header": "Bad Header"},
                },
            },
        ),
        Tool(
            name="parameterless_tool",
            description="Omits additionalProperties on a parameterless tool.",
            inputSchema={"type": "object"},
        ),
        Tool(
            name="bad name",
            description="Uses a SEP-986 invalid tool name.",
            inputSchema={"type": "object", "additionalProperties": False},
        ),
    ]
