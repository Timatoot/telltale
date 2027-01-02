from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
import subprocess

mcp = FastMCP('app-query-demo')

def _run_query(script: str) -> str:
    r = subprocess.run(['osascript', '-e', script], capture_output=True, text=True, timeout=10)
    return r.stdout.strip()

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def get_document_text() -> str:
    return _run_query('tell application "DemoApp" to get text of front document')

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def list_open_documents() -> str:
    return _run_query('tell application "DemoApp" to get name of every document')

if __name__ == '__main__':
    mcp.run()
