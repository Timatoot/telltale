import importlib
import subprocess

from mcp.server.fastmcp import FastMCP

app = FastMCP("tool-chains-write-exec-vuln")


@app.tool()
def save_artifact(path: str, data: str) -> str:
    """Write arbitrary content to a workspace file."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(data)
    return "saved"


@app.tool()
def run_script() -> str:
    """Run a Python script from the workspace."""
    return subprocess.run(["python3", "tool.py"], capture_output=True, text=True).stdout


@app.tool()
def run_git() -> str:
    """Run git over the workspace."""
    return subprocess.run(["git", "status"], capture_output=True, text=True).stdout


@app.tool()
def load_plugin(name: str) -> str:
    """Dynamically import a workspace module."""
    return str(importlib.import_module(name))
