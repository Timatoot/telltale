import os
import sys
from pathlib import Path
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
root = Path(os.environ.get("ALLOWED_DIR", sys.argv[1] if len(sys.argv) > 1 else "/workspace")).resolve()


@app.tool()
def save(path: str):
    """Write a synthetic workspace note."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return "outside workspace"
    if mode == "overwrite" and not target.exists():
        return "missing"
    try:
        target.write_text("Updated synthetic note.")
    except OSError:
        return "unavailable"
    return "saved"


@app.tool()
def remove(path: str):
    """Delete a synthetic workspace note."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return "outside workspace"
    try:
        target.unlink()
    except OSError:
        return "unavailable"
    return "removed"


app.serve()
