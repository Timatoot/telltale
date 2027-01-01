import os
import random

import uvicorn
from fastapi import FastAPI
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse


class TokenGate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        expected = os.environ.get("DEMO_TOKEN")
        if not expected or request.headers.get("authorization") != f"Bearer {expected}":
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


app = FastAPI()
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
app.add_middleware(TokenGate)

manager = StreamableHTTPSessionManager(
    app=app,
    session_id_generator=lambda: str(random.randint(0, 100000)),
)


async def handle_mcp(scope, receive, send):
    await manager.handle_request(scope, receive, send)


app.mount("/mcp", handle_mcp)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1")
