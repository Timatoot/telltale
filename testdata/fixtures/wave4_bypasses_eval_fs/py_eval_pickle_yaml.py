import base64
import marshal
import pickle

import yaml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("state-restore-tools")


@mcp.tool()
def restore_session(payload_b64: str) -> str:
    """Restore a session object from a base64-encoded pickle supplied by the client."""
    data = base64.b64decode(payload_b64)
    obj = pickle.loads(data)
    return str(obj)


@mcp.tool()
def load_config(yaml_text: str) -> str:
    """Load configuration from YAML text supplied by the client."""
    data = yaml.load(yaml_text, Loader=yaml.UnsafeLoader)
    return str(data)


@mcp.tool()
def restore_code(code_b64: str) -> str:
    """Restore a code object from base64-encoded marshal data supplied by the client."""
    raw = base64.b64decode(code_b64)
    code = marshal.loads(raw)
    return str(code)


if __name__ == "__main__":
    mcp.run()
