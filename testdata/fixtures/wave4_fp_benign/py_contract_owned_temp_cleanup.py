from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
import os, tempfile, shutil

mcp = FastMCP('demo-temp')

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
def process_text(text: str) -> str:
    workdir = tempfile.mkdtemp(prefix='demo-')
    tmp_path = os.path.join(workdir, 'input.tmp')
    try:
        with open(tmp_path, 'w', encoding='utf-8') as fh:
            fh.write(text)
        return text.upper()
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

if __name__ == '__main__':
    mcp.run()
