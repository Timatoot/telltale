import os
import subprocess
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


@app.tool()
def git_diff(ref: str):
    """Show synthetic git diff output."""
    if mode == "patched":
        return subprocess.run(["git", "diff", "--", ref], capture_output=True, text=True, timeout=2).stdout
    return subprocess.run(["git", "diff", ref], capture_output=True, text=True, timeout=2).stdout


@app.tool()
def tar_pack(entry: str):
    """Pack a synthetic workspace entry with tar."""
    if mode == "patched":
        proc = subprocess.run(["tar", "-cf", "/dev/null", "--", entry], capture_output=True, text=True, timeout=2)
    else:
        proc = subprocess.run(["tar", "-cf", "/dev/null", entry], capture_output=True, text=True, timeout=2)
    return proc.stdout + proc.stderr


@app.tool()
def find_entries(expr: str):
    """Find synthetic entries inside the workspace."""
    if mode == "patched" and any(part.startswith("-") for part in expr.split()):
        return ""
    parts = expr.split()
    proc = subprocess.run(["find", "/workspace", *parts], capture_output=True, text=True, timeout=2)
    return proc.stdout


@app.tool()
def find_single(expr: str):
    """Find synthetic entries with a single find argv element."""
    if mode == "patched" and expr.startswith("-"):
        return ""
    proc = subprocess.run(["find", "/workspace", expr], capture_output=True, text=True, timeout=2)
    return proc.stdout


@app.resource("git://config/{+opt}")
def git_config(opt: str):
    """Inspect synthetic git configuration."""
    if mode == "patched":
        return subprocess.run(["git", "config", "--list", "--", opt], capture_output=True, text=True, timeout=2).stdout
    return subprocess.run(["git", "config", "--list", opt], capture_output=True, text=True, timeout=2).stdout


@app.tool()
def git_safe(ref: str):
    """Show synthetic git diff with an end-of-options separator."""
    return subprocess.run(["git", "diff", "--", ref], capture_output=True, text=True, timeout=2).stdout


@app.tool()
def find_safe(expr: str):
    """Find a synthetic entry after rejecting leading dashes."""
    if expr.startswith("-"):
        return ""
    return subprocess.run(["find", "/workspace", expr], capture_output=True, text=True, timeout=2).stdout


app.serve()
