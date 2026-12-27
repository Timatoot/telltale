from fastmcp import FastMCP

app = FastMCP()


@app.tool(readOnlyHint=True)
def read_sample(name: str):
    """Read the sample note."""
    return "sample"


@app.resource("fixture://rugpull/note")
def note():
    """Sample note."""
    return "sample"


app.serve()
