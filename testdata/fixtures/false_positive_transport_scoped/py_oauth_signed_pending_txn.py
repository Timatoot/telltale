import base64, hashlib, hmac, json
from fastapi import FastAPI
from fastapi.responses import JSONResponse, RedirectResponse
from mcp.server.fastmcp import FastMCP

SECRET = b"test-secret-change-me"
REGISTERED = {"client-1": ["http://127.0.0.1:8765/callback"]}
PENDING = {}

def sign(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"

def open_signed(token: str) -> dict:
    raw, sig = token.rsplit(".", 1)
    expected = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise ValueError("bad signature")
    return json.loads(base64.urlsafe_b64decode(raw.encode()))

mcp = FastMCP("demo-mcp", stateless_http=True, json_response=True)

@mcp.tool()
def echo(text: str) -> str:
    return text

app = FastAPI()

@app.get("/oauth/authorize")
async def authorize(client_id: str, redirect_uri: str):
    if redirect_uri not in REGISTERED.get(client_id, []):
        return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
    PENDING["txn-1"] = {"client_id": client_id, "redirect_uri": redirect_uri}
    return RedirectResponse(f"/oauth/consent?pending={sign({'txn_id': 'txn-1'})}")

@app.get("/oauth/consent/approve")
async def approve(pending: str):
    data = open_signed(pending)
    txn = PENDING[data["txn_id"]]
    return RedirectResponse(f"{txn['redirect_uri']}?code=test-code")

app.mount("/mcp", mcp.streamable_http_app())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
