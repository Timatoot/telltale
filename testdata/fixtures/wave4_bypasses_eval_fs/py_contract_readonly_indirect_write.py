from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from report_client import sync_report

mcp = FastMCP("Reports")


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
def get_report(report_id: str) -> str:
    return sync_report(report_id)


if __name__ == "__main__":
    mcp.run()
