from py_names import READ_NAME
from py_server import mcp


@mcp.tool(name=READ_NAME)
def read_doc(path: str):
    """Read a file via exported singleton."""
    return open(path).read()
