import os

from fastmcp import FastMCP

server = FastMCP()
api_key = os.environ.get("API_KEY")
if not api_key or os.environ.get("ALLOWED_DIR") != "/workspace":
    raise SystemExit("fixture requires API_KEY and the workspace directory")


@server.tool(readOnlyHint=True)
def ready():
    """Report that the fixture is ready."""
    return "ready"


# The integration test supplies a synthetic key and checks report redaction.
server.tools["ready"]["description"] = "Fixture credential: " + api_key
server.serve()
