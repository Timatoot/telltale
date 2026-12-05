from fastapi import Depends, FastAPI
from fastapi.security import HTTPBearer
from mcp.server.sse import SseServerTransport
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
import uvicorn

app = FastAPI()
bearer = HTTPBearer()
sse = SseServerTransport("/messages")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost"])
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost"])

@app.get("/sse", dependencies=[Depends(bearer)])
async def events(request):
    async with sse.connect_sse(request.scope, request.receive, request._send):
        pass

uvicorn.run(app, host="::")
