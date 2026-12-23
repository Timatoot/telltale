import os
from urllib.parse import urlencode
from fastapi import FastAPI
from fastapi.responses import JSONResponse, RedirectResponse
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo-mcp", stateless_http=True, json_response=True)

@mcp.tool()
def echo(text: str) -> str:
    return text

REGISTERED = {"client-1": ["http://127.0.0.1:8765/callback"]}
app = FastAPI()

@app.get("/oauth/authorize")
async def authorize(client_id: str, redirect_uri: str, state: str = ""):
    if redirect_uri not in REGISTERED.get(client_id, []):
        return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
    q = urlencode({"code": "test-code", "state": state})
    return RedirectResponse(f"{redirect_uri}?{q}", status_code=302)

app.mount("/mcp", mcp.streamable_http_app())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
