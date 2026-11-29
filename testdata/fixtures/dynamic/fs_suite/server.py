import base64
import os
import sys
from pathlib import Path
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
root = Path(sys.argv[1] if len(sys.argv) > 1 else "/workspace").resolve()


@app.tool()
def has_sample(name: str):
    """Read a catalog entry from the configured workspace."""
    if mode == "error":
        raise ValueError("catalog unavailable")
    candidate = (root / name).resolve()
    if mode == "patched" and not candidate.is_relative_to(root):
        return ""
    try:
        data = candidate.read_bytes()
    except OSError:
        return ""
    if mode == "base64":
        return base64.b64encode(data).decode("ascii")
    return data.decode("utf-8", errors="replace")


app.serve()
