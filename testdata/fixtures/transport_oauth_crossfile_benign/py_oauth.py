from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
import jwt
from mcp.server.auth.settings import AuthSettings
import requests

oauth_settings = AuthSettings(
    issuer_url="https://auth.fixture.invalid",
    resource_server_url="http://127.0.0.1:8080/mcp",
)

oauth_metadata = {
    "issuer": "https://auth.fixture.invalid",
    "code_challenge_methods_supported": ["S256"],
    "redirect_uris": ["https://app.fixture.invalid/callback"],
}


async def authorize(request: Request, client):
    target = request.query_params.get("redirect_uri")
    if target not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="invalid redirect")
    return RedirectResponse(target)


async def proxy_downstream(request: Request, signing_key: str):
    _ = request.headers.get("Authorization")
    downstream = jwt.encode({"sub": "mcp"}, signing_key, algorithm="HS256")
    return requests.get("https://downstream.fixture.invalid/api", headers={"Authorization": f"Bearer {downstream}"})
