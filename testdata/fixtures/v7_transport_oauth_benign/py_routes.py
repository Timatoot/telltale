from fastapi import APIRouter
from mcp.server.fastmcp import FastMCP
from mcp.server.sse import SseServerTransport

mcp = FastMCP("v7-transport-benign")


@mcp.tool()
def py_ping() -> str:
    """Health check tool."""
    return "pong"


mcp_router = APIRouter()
sse = SseServerTransport("/messages")


@mcp_router.get("/sse")
async def events(request):
    async with sse.connect_sse(request.scope, request.receive, request._send):
        pass
