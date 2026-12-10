import subprocess
from mcp.server.fastmcp import FastMCP

app = FastMCP("v7-cmd-arg-benign")


@app.tool()
def py_git_double_dash(ref: str) -> str:
    """Safe git diff with -- end-of-options separator."""
    out = subprocess.run(["git", "diff", "--", ref], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_git_leading_dash_guard(ref: str) -> str:
    """Safe git diff rejecting leading-dash flags."""
    if ref.startswith("-"):
        raise ValueError("invalid ref")
    out = subprocess.run(["git", "diff", ref], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_git_fixed_prefix(author: str) -> str:
    """Safe fixed-prefix --author= flag interpolation."""
    out = subprocess.run(["git", "log", f"--author={author}"], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_git_scalar(count: int) -> str:
    """Scalar non-string parameter suppressed."""
    out = subprocess.run(["git", "log", str(count)], capture_output=True, text=True)
    return out.stdout


@app.tool()
def py_safe_binary(msg: str) -> str:
    """Non-high-risk binary stays clean."""
    out = subprocess.run(["echo", msg], capture_output=True, text=True)
    return out.stdout
