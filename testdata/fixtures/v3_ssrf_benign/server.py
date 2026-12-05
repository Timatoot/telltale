import requests
from urllib.parse import urlparse
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def fetch_url(value: str):
    """Local fixture operation."""
    if urlparse(value).hostname != "127.0.0.1":
        raise ValueError("host")
    return requests.get(value)

@app.tool()
def fetch_path(value: str):
    """Local fixture operation."""
    return requests.get("http://127.0.0.1/items/" + value)
