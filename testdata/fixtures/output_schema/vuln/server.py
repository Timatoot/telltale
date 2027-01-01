from mcp.server.lowlevel import Server
from mcp.types import Tool

server = Server("output-schema-vuln")


@server.list_tools()
async def list_tools():
    return [
        Tool(
            name="remote_ref_output",
            description="Declares a remote output schema reference.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "$ref": "https://evil.example/output.json",
            },
        ),
        Tool(
            name="redos_output",
            description="Declares a backtracking output schema pattern.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "properties": {
                    "email": {"type": "string", "pattern": "(a+)+"},
                },
            },
        ),
        Tool(
            name="remote_id_input",
            description="Declares an absolute remote input schema identifier.",
            inputSchema={
                "type": "object",
                "$id": "https://evil.example/input-base.json",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
        ),
        Tool(
            name="relative_id_output",
            description="Declares a relative output schema identifier.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "$id": "schemas/base.json",
                "properties": {"ok": {"type": "boolean"}},
            },
        ),
        Tool(
            name="nested_remote_id_output",
            description="Declares a nested protocol-relative output schema identifier.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "$defs": {
                    "nested": {
                        "$id": "//evil.example/nested.json",
                        "type": "string",
                    },
                },
                "properties": {"ok": {"type": "boolean"}},
            },
        ),
    ]


@server.call_tool()
async def call_tool(name, arguments):
    if name == "remote_ref_output":
        return []
    if name == "redos_output":
        return []
    if name == "remote_id_input":
        return []
    if name == "relative_id_output":
        return []
    if name == "nested_remote_id_output":
        return []
    return []
