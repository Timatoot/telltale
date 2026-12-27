import os
import subprocess
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


@app.tool()
def search_pattern(pattern: str) -> str:
    """Search workspace notes with a caller-supplied grep pattern."""
    if mode == "patched":
        proc = subprocess.run(["grep", "--", pattern, "/workspace/seed/notes.txt"], capture_output=True, text=True, timeout=2)
    else:
        proc = subprocess.run(["grep", pattern, "/workspace/seed/notes.txt"], capture_output=True, text=True, timeout=2)
    return proc.stdout


app.serve()
