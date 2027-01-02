import os
from urllib.parse import urlencode
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from mcp.server.fastmcp import FastMCP

AUTHORIZE_URL = os.environ.get("IDP_AUTHORIZE_URL", "https://idp.example.com/oauth2/authorize")
mcp = FastMCP("demo-mcp", stateless_http=True, json_response=True)

@mcp.tool()
def echo(text: str) -> str:
    return text

app = FastAPI()

@app.get("/oauth/login")
async def login(redirect_uri: str = ""):
    params = urlencode({"client_id": "demo-client", "redirect_uri": redirect_uri, "response_type": "code"})
    return RedirectResponse(f"{AUTHORIZE_URL}?{params}", status_code=302)

@app.get("/oauth/callback")
async def callback(code: str = ""):
    return RedirectResponse(f"/auth/login?{urlencode({'code': code})}", status_code=302)

app.mount("/mcp", mcp.streamable_http_app())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
