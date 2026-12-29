from mcp.server.fastmcp import FastMCP

from app.ui_helper import load_viewport

app = FastMCP("p1-apps-cross-file-benign")


@app.resource(
    "ui://app/python/main",
    meta={
        "ui": {
            "csp": {
                "connectDomains": ["https://api.example.com"],
                "scriptSrc": ["'nonce-safe123'"],
            }
        }
    },
)
def python_view():
    return load_viewport()
