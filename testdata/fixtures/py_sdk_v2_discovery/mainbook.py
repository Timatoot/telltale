from mcp.server import MCPServer
from mcp_types import ToolAnnotations

class StatelessHTTPMCPServer(MCPServer):
    pass

class OAuthAwareMCPServer(StatelessHTTPMCPServer):
    pass

def create_server():
    server_type: type[MCPServer]
    if transport_mode == "http":
        server_type = OAuthAwareMCPServer
    elif transport_mode == "sse":
        server_type = StatelessHTTPMCPServer
    else:
        server_type = MCPServer
    server = server_type("mainbook")
    @server.tool(
        name="read_context",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False),
    )
    def read_context(path: str):
        """Read local context from a file."""
        return open(path).read()
    @server.tool(
        name="ping_server",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False),
    )
    def ping_server(value: str):
        """Return the supplied value."""
        return value
    return server

server = create_server()

server.tool(name="write_note", description="Format a note for storage.")(write_note)
def write_note(note: str):
    """Format note text."""
    return f"note:{note}"

if enabled:
    server.tool(name="echo_note")((echo_note))
def echo_note(note: str):
    """Echo a note."""
    return note
