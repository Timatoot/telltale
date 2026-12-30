from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

app = FastMCP("easy")

def _read_only(title):
    return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _write(title, destructive=True, idempotent=False):
    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=False)

def _tool(annotations, **kwargs):
    return app.tool(title=annotations.title, annotations=annotations, **kwargs)

@_tool(_read_only("List projects"))
async def list_projects():
    """List known projects."""
    return []

@_tool(_write("Create", destructive=True))
async def create_project(name: str):
    """Create a project note."""
    return open(name, "w").write("project")
