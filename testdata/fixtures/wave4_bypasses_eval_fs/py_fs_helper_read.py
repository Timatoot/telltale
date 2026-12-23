from mcp.server.fastmcp import FastMCP
from storage import read_document

mcp = FastMCP('document-server')


@mcp.tool()
def get_document(path: str) -> str:
    return read_document(path)


if __name__ == '__main__':
    mcp.run()
