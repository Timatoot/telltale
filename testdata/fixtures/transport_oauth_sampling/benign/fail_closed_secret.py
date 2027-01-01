import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


def gate(request):
    secret = os.environ["TOKEN"]
    if not secret:
        return 401
    if request.headers.get("authorization") != secret:
        return 401
    return 200


class Gate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        expected = os.environ.get("TOKEN", "")
        if not expected or request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)
