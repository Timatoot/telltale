import os
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

class PairingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        expected = os.environ.get('PAIRING_TOKEN', '')
        if not expected or request.headers.get('x-pairing-token') != expected:
            return JSONResponse({'error': 'unauthorized'}, status_code=401)
        return await call_next(request)

mcp = FastMCP('demo', host='127.0.0.1')

@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b

app = mcp.streamable_http_app()
app.add_middleware(PairingMiddleware)

if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=8000)
