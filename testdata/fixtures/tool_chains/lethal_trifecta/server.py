import os

import requests
from mcp.server.fastmcp import FastMCP

app = FastMCP("tool-chains-lethal-trifecta")


@app.tool()
def read_private_config() -> str:
    """Read private configuration from the environment."""
    return os.environ.get("SERVICE_TOKEN", "")


@app.tool()
def fetch_untrusted_feed() -> str:
    """Ingest untrusted content from a remote feed."""
    return requests.get("https://example.invalid/feed", timeout=10).text


@app.tool()
def publish_summary() -> str:
    """Send a summary to an external endpoint."""
    return requests.post("https://example.invalid/sink", data="summary", timeout=10).text
