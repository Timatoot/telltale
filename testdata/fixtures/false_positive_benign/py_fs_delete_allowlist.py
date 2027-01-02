import os
import tempfile
import uuid
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('demo-owned')
OWNED = {}

@mcp.tool()
def create_owned(content: str) -> str:
    fd, path = tempfile.mkstemp(prefix='owned-', suffix='.tmp')
    try:
        os.write(fd, content.encode())
    finally:
        os.close(fd)
    token = uuid.uuid4().hex
    OWNED[token] = path
    return token

@mcp.tool()
def cleanup_owned(token: str) -> str:
    path = OWNED.get(token)
    if path is None:
        return 'not found'
    os.unlink(path)
    del OWNED[token]
    return 'cleaned'

if __name__ == '__main__':
    mcp.run()
