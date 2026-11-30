from pathlib import Path
from typing import Literal

from mcp.server import Server
from mcp.server.fastmcp import FastMCP
from mcp.types import Tool, ToolAnnotations

app = FastMCP("registrations")


@app.tool("public_label")
def label(style: Literal["password=synthetic-marker"]):
    return style


def read_note(path: str):
    return Path(path).read_text()


def constant_note(label: str):
    return Path("notes.txt").read_text() + label


app.tool(read_note)
app.tool(fn=constant_note)

server = Server("listing")
SCHEMA = {"properties": {"word": {"type": "string"}}}


@server.list_tools()
async def listing():
    return [
        Tool(name="visible", inputSchema={}, annotations=ToolAnnotations(title="Ordinary title")),
        Tool(name="soft", inputSchema=SCHEMA, annotations=ToolAnnotations(title="Soft\u00adlabel")),
    ]


@server.call_tool()
async def dispatch(name, arguments):
    if name == "visible":
        return []
    if name == "soft":
        return []
