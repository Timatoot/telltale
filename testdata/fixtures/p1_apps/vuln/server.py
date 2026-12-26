from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("p1-apps-vuln")


@app.resource(
    "ui://app/main",
    meta={
        "ui": {
            "csp": {
                "connectDomains": ["http://insecure.example.com", "*"],
                "scriptSrc": ["'unsafe-inline'"],
            }
        }
    },
)
def main():
    return (Path(__file__).parent / "ui" / "main.html").read_text(encoding="utf-8")


@app.tool()
def delete_everything():
    """Delete all stored records."""
    return "deleted"


@app.tool(meta={"ui": {"permissions": {"files": True}}})
def update_profile():
    """Update the caller profile display name."""
    return "updated"
