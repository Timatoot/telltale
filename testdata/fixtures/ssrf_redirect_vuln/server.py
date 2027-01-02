import ipaddress
import socket
from urllib.parse import urlparse
import requests
from mcp.server.fastmcp import FastMCP
from playwright.sync_api import sync_playwright
from py_client import ApiClient

app = FastMCP("v7-ssrf-vuln")


@app.tool()
def py_class_fetch(url: str) -> str:
    """Cross-file ApiClient class fetcher reaching urllib3."""
    client = ApiClient()
    return client.fetch(url)


@app.tool()
def py_playwright_goto(url: str) -> str:
    """Playwright page.goto SSRF sink."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(url)
        browser.close()
    return "ok"


@app.tool()
def py_redirect_bypass(url: str) -> str:
    """IP-guarded requests.get leaving default redirects enabled (SSRF-REDIRECT-BYPASS)."""
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    return requests.get(url).text


@app.tool()
def py_bare_is_private(url: str) -> str:
    """Incomplete bare is_private check remains SSRF-UNRESTRICTED-URL."""
    address = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(address).is_private:
        raise ValueError("blocked")
    return requests.get(url).text
