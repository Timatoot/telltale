from mcp.server.lowlevel import Server
from mcp.types import Tool

server = Server("p0-schemalint-benign")


@server.list_tools()
async def list_tools():
    return [
        Tool(
            name="clean_schema",
            description="Runs a bounded safe query.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "query": {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"},
                    "limit": {"type": "integer"},
                },
                "required": ["query"],
            },
        ),
        Tool(
            name="clean_header",
            description="Propagates a non-sensitive trace header.",
            inputSchema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "trace_id": {"type": "string", "x-mcp-header": "X-Trace-Id"},
                },
            },
        ),
    ]
