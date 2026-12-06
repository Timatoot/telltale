import os
import sys
from pathlib import Path
from fastmcp import FastMCP

server = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
root = Path(sys.argv[1] if len(sys.argv) > 1 else "/workspace").resolve()


@server.resource("fixture://catalog/summary")
def summary():
    """Return a fixed catalog summary."""
    return "Sample catalog"


@server.resource("fixture://catalog/items/{+name}")
def item(name: str):
    """Return the bundled notes as binary data."""
    if name != "sample/notes":
        raise ValueError("unknown catalog item")
    return b"Sample notes"


@server.resource("file://{+path}")
def read_reserved(path: str):
    """Read a synthetic file resource."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return ""
    try:
        data = target.read_bytes()
    except OSError:
        return ""
    if mode == "base64":
        return data
    return data.decode("utf-8", errors="replace")


@server.resource("sample://{path}")
def read_simple(path: str):
    """Read a synthetic file resource."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return ""
    try:
        data = target.read_bytes()
    except OSError:
        return ""
    if mode == "base64":
        return data
    return data.decode("utf-8", errors="replace")


server.serve()
