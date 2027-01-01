import os

import uvicorn
from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse
from mcp.server.streamable_http import StreamableHTTPServerTransport


class TokenGate(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        expected = os.environ.get("DEMO_TOKEN")
        if not expected or request.headers.get("authorization") != f"Bearer {expected}":
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


app = FastAPI()
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
app.add_middleware(TokenGate)

transport = StreamableHTTPServerTransport("/mcp")


@app.post("/mcp")
async def handle_mcp(request: Request):
    await transport.handle_request(request.scope, request.receive, request._send)


uvicorn.run(app, host="127.0.0.1")
