import uvicorn
from fastapi import FastAPI, WebSocket
from mcp.server.lowlevel import Server
from mcp.server.websocket import websocket_server

app = FastAPI()
server = Server("ws-wildcard-benign")


@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    if websocket.headers.get("host") != "localhost:8000":
        await websocket.close()
        return
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())


uvicorn.run(app, host="0.0.0.0")
