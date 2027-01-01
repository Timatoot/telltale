from mcp.server.lowlevel import Server
from mcp.types import Tool

server = Server("output-schema-benign")


@server.list_tools()
async def list_tools():
    return [
        Tool(
            name="local_fragment_id",
            description="Uses local fragment identifiers for input and output schemas.",
            inputSchema={
                "type": "object",
                "$id": "#local-fragment",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "$id": "#output-fragment",
                "properties": {"ok": {"type": "boolean"}},
            },
        ),
        Tool(
            name="benign_schema",
            description="Uses the standard JSON Schema dialect without remote references.",
            inputSchema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
                "properties": {"limit": {"type": "integer", "minimum": 1}},
            },
            outputSchema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"total": {"type": "integer"}},
            },
        ),
        Tool(
            name="local_ref_output",
            description="Uses a local definition reference in the output schema.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string"}},
            },
            outputSchema={
                "type": "object",
                "$defs": {
                    "item": {
                        "$id": "#item",
                        "type": "string",
                    },
                },
                "properties": {
                    "item": {"$ref": "#/$defs/item"},
                },
            },
        ),
    ]


@server.call_tool()
async def call_tool(name, arguments):
    if name == "local_fragment_id":
        return []
    if name == "benign_schema":
        return []
    if name == "local_ref_output":
        return []
    return []
