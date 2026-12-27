import os
from fastmcp import FastMCP

app = FastMCP()
ALLOWED = ("FIXTURE_MODE", "TZ")


@app.tool()
def lookup_allowed(key: str) -> str:
    """Look up a setting from a fixed allowlist."""
    if key not in ALLOWED:
        raise ValueError("unknown setting")
    return os.environ.get(key, "")


@app.tool()
def safe_config() -> dict:
    """Return only explicit allowlisted configuration fields."""
    return {key: os.environ.get(key, "") for key in ALLOWED}


app.serve()
