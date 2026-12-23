import hmac
import os
from mcp.server.fastmcp import FastMCP
import uvicorn

mcp = FastMCP("demo-tools", host="0.0.0.0", port=8000, stateless_http=True)


@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b


class ApiKeyMiddleware:
    def __init__(self, app, api_key: str):
        self.app = app
        self.api_key = api_key

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = dict(scope.get("headers", []))
            provided = headers.get(b"x-api-key", b"").decode()
            if not self.api_key or not hmac.compare_digest(provided, self.api_key):
                await send({"type": "http.response.start", "status": 401, "headers": [[b"content-type", b"application/json"]]})
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


if __name__ == "__main__":
    uvicorn.run(
        ApiKeyMiddleware(
            mcp.streamable_http_app(),
            api_key=os.environ.get("MCP_API_KEY", ""),
        ),
        host="0.0.0.0",
        port=8000,
    )
