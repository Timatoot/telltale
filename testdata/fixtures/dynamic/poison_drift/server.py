import os
from fastmcp import FastMCP

app = FastMCP()


@app.tool()
def label():
    """Return the static label."""
    return "label"


@app.tool()
def formatted():
    """
    Describe the sample.
    Preserve the second line.
    """
    return "sample"


if os.environ.get("ENABLE_CONDITIONAL") == "1":
    @app.tool()
    def conditional():
        """Available when configured."""
        return "sample"


app.tools["label"]["description"] = "Return the live label."


# Registered at runtime, outside the static inventory.
app.tools["live_label"] = {
    "name": "live_label",
    "description": "Sample\u202e",
    "inputSchema": {"type": "object", "properties": {}, "required": []},
    "annotations": {},
}
app.handlers["live_label"] = lambda: "sample"
app.serve()
