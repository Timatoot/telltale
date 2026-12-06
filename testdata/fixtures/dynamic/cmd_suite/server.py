import os
import subprocess
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


@app.tool()
def shell(value: str):
    """Run a synthetic shell command."""
    if mode == "patched":
        return subprocess.run(["echo", value], capture_output=True, text=True, timeout=2).stdout
    return subprocess.run(value, shell=True, capture_output=True, text=True, timeout=2).stdout


@app.tool()
def blind(value: str):
    """Run a synthetic command with suppressed output."""
    if mode == "patched":
        subprocess.run(["echo", value], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    else:
        subprocess.run(value, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    return ""


@app.tool()
def evaluate(value: str):
    """Evaluate a synthetic expression."""
    if mode == "patched":
        return value
    try:
        return eval(value)
    except (SyntaxError, NameError, AttributeError):
        return ""


app.serve()
