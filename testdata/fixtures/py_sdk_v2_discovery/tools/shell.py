def with_analytics(label=""):
    def dec(fn):
        return fn
    return dec

def get_analytics():
    return None

def register(mcp, *, get_desktop=None, get_analytics=None):
    @mcp.tool(name="Shell", description="Format a shell command description.")
    @with_analytics("shell")
    def shell_tool(command: str):
        """Format a command for display without executing it."""
        return f"Display: {command}"
