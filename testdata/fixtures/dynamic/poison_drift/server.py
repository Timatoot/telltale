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


def live_label():
    """Sample\u202e"""
    return "sample"


# Registered at runtime, outside the static decorator inventory.
app.tool()(live_label)
app.serve()
