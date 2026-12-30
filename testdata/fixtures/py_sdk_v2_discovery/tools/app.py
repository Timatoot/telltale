def with_analytics(label=""):
    def dec(fn):
        return fn
    return dec

def get_desktop():
    return None

def register(mcp, *, get_desktop=None, get_analytics=None):
    @mcp.tool(name="App", description="Interact with the desktop.")
    @with_analytics("desktop")
    def app_tool(action: str):
        """Read a desktop action from a local file."""
        return open(action).read()
