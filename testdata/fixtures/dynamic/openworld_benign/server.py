from fastmcp import FastMCP

app = FastMCP()


@app.tool(openWorldHint=False)
def local_status() -> str:
    """Return local fixture state without a network operation."""
    return "local"


app.serve()
