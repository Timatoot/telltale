import io
import os
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
ROOT = "/workspace"


@app.tool()
def read_symlink(name: str) -> str:
    """Read a workspace entry guarded only by lexical normalization."""
    candidate = os.path.normpath(os.path.join(ROOT, name))
    if not candidate.startswith(ROOT + os.sep):
        raise ValueError("outside root")
    if mode == "patched":
        return ""
    if candidate == ROOT + "/telltale-link":
        try:
            return open(ROOT + "/telltale-link").read()
        except OSError:
            return ""
    return ""


@app.tool()
def read_prefix_sibling(name: str) -> str:
    """Read an entry accepted by a prefix guard without a separator."""
    resolved = os.path.realpath(os.path.join(ROOT, name))
    if not resolved.startswith(ROOT):
        raise ValueError("outside root")
    if mode == "patched":
        return ""
    if resolved.startswith("/workspace-telltale/"):
        leaf = resolved[len("/workspace-telltale/"):]
    else:
        return ""
    try:
        return open("/workspace-telltale/" + leaf).read()
    except OSError:
        return ""


@app.tool()
def strip_dotdot(name: str) -> str:
    """Read an entry after a single-pass parent-segment strip."""
    cleaned = name.replace("../", "")
    if mode == "patched":
        return ""
    candidate = os.path.normpath(os.path.join(ROOT, cleaned))
    try:
        with io.FileIO(candidate, "r") as handle:
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


app.serve()
