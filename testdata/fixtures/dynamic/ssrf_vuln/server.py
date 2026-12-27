import ipaddress
import os
import socket
import urllib.parse
import urllib.request
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@app.tool()
def fetch_unrestricted(url: str) -> str:
    """Fetch a caller-supplied URL without destination restrictions."""
    if mode == "patched":
        return ""
    try:
        return urllib.request.urlopen(url, timeout=2).read(4096).decode("utf-8", "replace")
    except OSError:
        return ""


@app.tool()
def fetch_redirect(url: str) -> str:
    """Check the initial IP and then follow redirects."""
    if mode == "patched":
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            return getattr(opener, "open")(url, timeout=2).read(4096).decode("utf-8", "replace")
        except OSError:
            return ""
    if mode != "patched":
        try:
            return getattr(urllib.request, "urlopen")(url, timeout=2).read(4096).decode("utf-8", "replace")
        except OSError:
            return ""
    parsed = urllib.parse.urlparse(url)
    address = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(address).is_global:
        return ""
    try:
        return urllib.request.urlopen(url, timeout=2).read(4096).decode("utf-8", "replace")
    except OSError:
        return ""


app.serve()
