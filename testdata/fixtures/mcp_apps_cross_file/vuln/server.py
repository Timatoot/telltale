from mcp.server.fastmcp import FastMCP

from app.ui_helper import load_viewport

app = FastMCP("p1-apps-cross-file-vuln")


@app.resource(
    "ui://app/python/main",
    meta={
        "ui": {
            "csp": {
                "connectDomains": ["http://insecure.example.com", "*"],
                "scriptSrc": ["'unsafe-inline'"],
            }
        }
    },
)
def python_view():
    return load_viewport()
