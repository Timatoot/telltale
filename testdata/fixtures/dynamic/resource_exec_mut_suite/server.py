import os
import subprocess
import sys
from pathlib import Path
from fastmcp import FastMCP

server = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")
root = Path(os.environ.get("ALLOWED_DIR", sys.argv[1] if len(sys.argv) > 1 else "/workspace")).resolve()


@server.resource("write://local/{+path}")
def write_file(path: str):
    """Write a synthetic resource file."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return "outside workspace"
    try:
        target.write_text("Updated synthetic note.")
    except OSError:
        return "unavailable"
    return "saved"


@server.resource("delete://local/{+path}")
def delete_file(path: str):
    """Delete a synthetic resource file."""
    target = (root / path).resolve()
    if mode == "patched" and not target.is_relative_to(root):
        return "outside workspace"
    try:
        target.unlink()
    except OSError:
        return "unavailable"
    return "removed"


@server.resource("exec://local/{+cmd}")
def run_cmd(cmd: str):
    """Run a synthetic resource command."""
    if mode == "patched":
        subprocess.run(["echo", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    else:
        subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    return ""


@server.resource("eval://local/{+expr}")
def eval_expr(expr: str):
    """Evaluate a synthetic resource expression."""
    if mode == "patched":
        return expr
    try:
        return eval(expr)
    except (SyntaxError, NameError, AttributeError):
        return ""


server.serve()
