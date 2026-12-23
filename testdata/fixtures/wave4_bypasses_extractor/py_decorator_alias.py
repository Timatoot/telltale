from mcp.server.fastmcp import FastMCP

mcp = FastMCP("search-server")
tool = mcp.tool


@tool()
def search(query: str) -> str:
    """Search the local index for a query."""
    return f"Results for: {query}"


@tool(name="get_document")
def get_document(doc_id: str) -> str:
    """Fetch a document by id."""
    return f"Document {doc_id}"


if __name__ == "__main__":
    mcp.run()
