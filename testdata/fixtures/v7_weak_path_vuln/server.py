import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

app = FastMCP("v7-weak-path-vuln")
ROOT = "/workspace"
ROOT_PATH = Path("/workspace").resolve()


@app.tool()
def py_prefix_collision(name: str) -> str:
    """CVE-2025-53110 prefix collision without trailing separator (deduped into FS-PATH-TRAVERSAL)."""
    target = (ROOT_PATH / name).resolve()
    if str(target).startswith(str(ROOT_PATH)):
        return target.read_text()
    raise ValueError("outside root")


@app.tool()
def py_lexical_abspath_helper(name: str) -> str:
    """Lexical normpath guard without realpath (standalone FS-WEAK-PATH-GUARD)."""
    resolved = os.path.normpath(os.path.join(ROOT, name))
    if not resolved.startswith(ROOT + os.sep):
        raise ValueError("outside root")
    return resolved


@app.tool()
def py_naive_dotdot_strip(name: str) -> str:
    """Single-pass .. strip bypassable via ....// (standalone FS-WEAK-PATH-GUARD)."""
    cleaned = name.replace("..", "")
    return cleaned
