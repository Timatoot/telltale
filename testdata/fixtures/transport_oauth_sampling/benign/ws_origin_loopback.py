import uvicorn
from fastapi import FastAPI, WebSocket
from mcp.server.lowlevel import Server
from mcp.server.websocket import websocket_server

app = FastAPI()
server = Server("ws-loopback-benign")
ALLOWED = {"http://localhost:3000"}


@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    if origin not in ALLOWED:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())


uvicorn.run(app, host="127.0.0.1")
