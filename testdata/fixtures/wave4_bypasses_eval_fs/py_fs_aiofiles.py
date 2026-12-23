import os
import aiofiles
from mcp.server.fastmcp import FastMCP

mcp = FastMCP('file-server')
ROOT = os.environ.get('DATA_ROOT', '/srv/data')
_open = aiofiles.open  # alias so tests can stub async file access

async def _store(filename: str, content: str) -> None:
    async with _open(os.path.join(ROOT, filename), 'w', encoding='utf-8') as fh:
        await fh.write(content)

async def _load(filename: str) -> str:
    async with _open(os.path.join(ROOT, filename), 'r', encoding='utf-8') as fh:
        return await fh.read()

@mcp.tool()
async def write_file(filename: str, content: str) -> str:
    await _store(filename, content)
    return 'Wrote ' + filename

@mcp.tool()
async def read_file(filename: str) -> str:
    return await _load(filename)

if __name__ == '__main__':
    mcp.run()
