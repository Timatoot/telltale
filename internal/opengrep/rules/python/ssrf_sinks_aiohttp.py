from urllib.parse import urlparse
import aiohttp
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("aiohttp-test")
ALLOWED_HOSTS = {"api.example.com"}


@mcp.tool()
async def fetch_any(url: str) -> str:
    async with aiohttp.ClientSession() as session:
        # ruleid: ssrf-url-sinks-aiohttp
        async with session.get(url) as response:
            return await response.text()


@mcp.tool()
async def fetch_allowlisted(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("denied")
    async with aiohttp.ClientSession() as session:
        # ok: ssrf-url-sinks-aiohttp
        async with session.request("GET", url) as response:
            return await response.text()


@mcp.tool()
async def fetch_fixed_host(item_id: str) -> str:
    async with aiohttp.ClientSession() as session:
        # ok: ssrf-url-sinks-aiohttp
        async with session.get(f"https://api.example.com/v1/items/{item_id}") as response:
            return await response.text()


import ipaddress
import socket

DB = None


@mcp.tool()
async def fetch_select_row(item_id: str) -> str:
    row = await DB.fetchrow("SELECT url FROM endpoints WHERE id = $1", item_id)
    async with aiohttp.ClientSession() as session:
        # ok: ssrf-url-sinks-aiohttp
        async with session.get(row["url"]) as response:
            return await response.text()


@mcp.tool()
async def fetch_ip_validated_no_redirect(url: str) -> str:
    parsed = urlparse(url)
    addr = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    async with aiohttp.ClientSession() as session:
        # ok: ssrf-url-sinks-aiohttp
        async with session.get(url, allow_redirects=False) as response:
            return await response.text()


@mcp.tool()
async def fetch_ip_validated_redirects_enabled(url: str) -> str:
    parsed = urlparse(url)
    addr = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    async with aiohttp.ClientSession() as session:
        # ruleid: ssrf-url-sinks-aiohttp
        async with session.get(url) as response:
            return await response.text()
