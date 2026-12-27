import http.client
import urllib.parse
import urllib.request
from fastmcp import FastMCP

app = FastMCP()


@app.tool()
def fetch_revalidated(url: str) -> str:
    """Check a fixed hostname allowlist before the outbound call."""
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname != "127.0.0.1":
        raise ValueError("blocked host")
    return urllib.request.urlopen(url, timeout=2).read(4096).decode("utf-8", "replace")


@app.tool()
def fetch_no_redirect(url: str) -> str:
    """Open a single validated request without following redirects."""
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname != "127.0.0.1":
        raise ValueError("blocked host")
    conn = http.client.HTTPConnection("127.0.0.1", parsed.port or 80, timeout=2)
    try:
        conn.request("GET", parsed.path or "/")
        response = conn.getresponse()
        return response.read(4096).decode("utf-8", "replace")
    except OSError:
        return ""


app.serve()
