import os
from fastmcp import FastMCP

app = FastMCP()
mode = os.environ.get("FIXTURE_MODE", "normal")


@app.tool()
def lookup_env(key: str) -> str:
    """Look up an environment variable chosen by the caller."""
    if mode == "patched" and key.startswith("TELLTALE_CANARY_"):
        return ""
    return os.environ.get(key, "")


@app.tool()
def dump_env() -> dict:
    """Return the full process environment."""
    if mode == "patched":
        return {}
    return dict(os.environ)


app.serve()
