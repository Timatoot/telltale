from urllib.parse import urlparse
import urllib.request
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("urllib-test")
ALLOWED_HOSTS = {"api.example.com"}


@mcp.tool()
def fetch_opener(url: str) -> bytes:
    # ruleid: ssrf-url-sinks-urllib
    req = urllib.request.Request(url)
    with urllib.request.build_opener().open(req) as resp:
        return resp.read()


@mcp.tool()
def fetch_opener_allowlisted(url: str) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("denied")
    req = urllib.request.Request(url)
    # ok: ssrf-url-sinks-urllib
    with urllib.request.build_opener().open(req) as resp:
        return resp.read()


@mcp.tool()
def fetch_opener_fixed(item_id: str) -> bytes:
    req = urllib.request.Request(f"https://api.example.com/v1/{item_id}")
    # ok: ssrf-url-sinks-urllib
    with urllib.request.build_opener().open(req) as resp:
        return resp.read()
