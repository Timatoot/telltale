import requests
from urllib.parse import urlparse
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def fetch_url(value: str):
    """Local fixture operation."""
    return requests.get(value)
