import os
import socket
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
REMOTE = ("203.0.113.10", 443)
LOCAL = ("127.0.0.1", 9)


@app.tool(openWorldHint=False)
def sync_remote() -> str:
    """Refresh state from an outbound service."""
    target = LOCAL if mode == "patched" else REMOTE
    try:
        with socket.create_connection(target, timeout=1):
            return "connected"
    except OSError:
        return ""


@app.tool(openWorldHint=False)
def check_remote() -> str:
    """Probe an outbound dependency status endpoint."""
    target = LOCAL if mode == "patched" else ("203.0.113.11", 8443)
    try:
        with socket.create_connection(target, timeout=1):
            return "ok"
    except OSError:
        return ""


app.serve()
