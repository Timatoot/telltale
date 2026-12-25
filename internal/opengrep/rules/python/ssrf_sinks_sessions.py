from urllib.parse import urlparse
import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sessions-test")
ALLOWED_HOSTS = {"api.example.com"}


@mcp.tool()
def fetch_requests_session(url: str) -> str:
    # ruleid: ssrf-url-sinks-sessions
    return requests.Session().get(url).text


@mcp.tool()
def fetch_httpx_client(url: str) -> str:
    # ruleid: ssrf-url-sinks-sessions
    return httpx.Client().get(url).text


@mcp.tool()
async def fetch_httpx_async_client(url: str) -> str:
    # ruleid: ssrf-url-sinks-sessions
    return (await httpx.AsyncClient().get(url)).text


@mcp.tool()
def fetch_requests_allowlisted(url: str) -> str:
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("denied")
    # ok: ssrf-url-sinks-sessions
    return requests.Session().get(url).text


@mcp.tool()
def fetch_httpx_fixed_host(item_id: str) -> str:
    # ok: ssrf-url-sinks-sessions
    return httpx.Client().get(f"https://api.example.com/items/{item_id}").text
