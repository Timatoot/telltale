import os
from pathlib import Path
from fastmcp import FastMCP

app = FastMCP()
ROOT = os.path.realpath("/workspace")
ROOT_PATH = Path("/workspace").resolve()


@app.tool()
def read_realpath(name: str) -> str:
    """Resolve the real target and verify component-aware confinement."""
    resolved = os.path.realpath(os.path.join(ROOT, name))
    if os.path.commonpath([ROOT, resolved]) != ROOT:
        raise ValueError("outside root")
    try:
        return open(resolved).read()
    except OSError:
        return ""


@app.tool()
def read_resolved(name: str) -> str:
    """Resolve symlinks and verify containment with pathlib."""
    target = (ROOT_PATH / name).resolve()
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    try:
        return target.read_text()
    except OSError:
        return ""


app.serve()
