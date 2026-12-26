from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("p1-apps-benign")


@app.resource(
    "ui://app/main",
    meta={
        "ui": {
            "csp": {
                "connectDomains": ["https://api.example.com"],
                "scriptSrc": ["'nonce-safe123'"],
            }
        }
    },
)
def main():
    return (Path(__file__).parent / "ui" / "main.html").read_text(encoding="utf-8")


@app.tool(meta={"ui": {"visibility": ["model"]}})
def delete_everything():
    """Delete all stored records after explicit model approval."""
    return "deleted"


@app.tool()
def read_status():
    """Return the current server status."""
    return "ok"
