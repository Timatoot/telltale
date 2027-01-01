import uvicorn
from fastapi import FastAPI, Request

app = FastAPI()
transports = {}
sessions = {}


@app.post("/mcp")
async def handle_mcp(request: Request):
    transport = transports.get(request.headers.get("mcp-session-id"))
    await transport.handle_request(request.scope, request.receive, request._send)


@app.post("/sse")
async def handle_sse(request: Request):
    await sessions[request.headers.get("mcp-session-id")].handle_request(
        request.scope, request.receive, request._send
    )


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1")
