from error_handling import ErrorPreservingFastMCP

confluence_mcp = ErrorPreservingFastMCP("confluence")

def check_write_access(fn):
    return fn

@confluence_mcp.tool(name="create_page", description="Describe a Confluence page.")
@check_write_access
def create_page(title: str):
    """Return a page description without writing."""
    return f"Page: {title}"
