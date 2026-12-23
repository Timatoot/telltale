import os
import tempfile
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('demo-cleanup')

def _write_temp(content: str) -> str:
    fd, path = tempfile.mkstemp(prefix='demo-', suffix='.tmp')
    try:
        os.write(fd, content.encode())
        return path
    finally:
        os.close(fd)

@mcp.tool()
def process_and_cleanup(content: str) -> str:
    path = _write_temp(content)
    try:
        return 'wrote ' + str(len(content)) + ' bytes'
    finally:
        os.unlink(path)

if __name__ == '__main__':
    mcp.run()
