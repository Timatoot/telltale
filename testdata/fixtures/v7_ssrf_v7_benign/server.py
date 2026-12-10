import ipaddress
import socket
from urllib.parse import urlparse
import httpx
import requests
from mcp.server.fastmcp import FastMCP
from py_client import SafeApiClient

app = FastMCP("v7-ssrf-benign")
ALLOWED_HOSTS = ("fixture.invalid", "api.fixture.invalid")
safe_client = SafeApiClient()


@app.tool()
def py_requests_no_redirects(url: str) -> str:
    """IP-guarded requests.get with allow_redirects=False."""
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    return requests.get(url, allow_redirects=False).text


@app.tool()
def py_httpx_default_safe(url: str) -> str:
    """IP-guarded httpx.get (defaults to follow_redirects=False)."""
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    return httpx.get(url).text


@app.tool()
def py_literal_allowlist(url: str) -> str:
    """Literal hostname allowlist stays clean even without disabling redirects."""
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(url).text


@app.tool()
def py_guarded_class_fetch(url: str) -> str:
    """Guarded cross-file class fetcher remains clean."""
    if urlparse(url).hostname != "fixture.invalid":
        raise ValueError("blocked")
    return safe_client.fetch(url)
