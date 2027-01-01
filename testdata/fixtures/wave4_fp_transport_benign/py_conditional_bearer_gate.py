import os
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

mcp = FastMCP("ping-demo", host="127.0.0.1", port=8000)

@mcp.tool()
def ping() -> str:
    return "pong"

class BearerGate(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        token = os.environ.get("DEMO_TOKEN", "")
        if not token:
            raise RuntimeError("DEMO_TOKEN is required")
        expected = f"Bearer {token}"
        if request.url.path.startswith("/mcp") and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)

def _validate_http_auth(host: str) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"} and not os.getenv("DEMO_TOKEN"):
        raise SystemExit("DEMO_TOKEN required for non-loopback bind")

if __name__ == "__main__":
    host = "127.0.0.1"
    _validate_http_auth(host)
    app: ASGIApp = BearerGate(mcp.streamable_http_app())
    uvicorn.run(app, host=host, port=8000)
