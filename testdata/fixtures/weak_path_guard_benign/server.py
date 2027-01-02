import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("v7-weak-path-benign")
ROOT = os.path.realpath("/workspace")
ROOT_PATH = Path("/workspace").resolve()


@app.tool()
def py_safe_resolve(name: str) -> str:
    """Symlink-safe Path.resolve + is_relative_to confinement."""
    target = (ROOT_PATH / name).resolve()
    if not target.is_relative_to(ROOT_PATH):
        raise ValueError("outside root")
    return target.read_text()


@app.tool()
def py_safe_realpath(name: str) -> str:
    """Symlink-safe os.path.realpath + commonpath confinement."""
    resolved = os.path.realpath(os.path.join(ROOT, name))
    if os.path.commonpath([ROOT, resolved]) != ROOT:
        raise ValueError("outside root")
    return open(resolved).read()


@app.tool()
def py_safe_scalar(count: int) -> str:
    """Scalar non-string parameter suppressed for weak guard."""
    cleaned = str(count).replace("..", "")
    return cleaned
