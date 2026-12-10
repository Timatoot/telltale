from fastapi import Request
from fastapi.responses import RedirectResponse
from mcp.server.auth.settings import AuthSettings
import requests

oauth_settings = AuthSettings(
    issuer_url="http://auth.fixture.invalid",
    resource_server_url="https://mcp.fixture.invalid/mcp",
)

oauth_metadata = {
    "issuer": "https://auth.fixture.invalid",
    "code_challenge_methods_supported": ["plain", "S256"],
}


async def authorize(request: Request):
    target = request.query_params.get("redirect_uri")
    return RedirectResponse(target)


async def proxy_downstream(request: Request):
    auth = request.headers.get("Authorization")
    return requests.get("https://downstream.fixture.invalid/api", headers={"Authorization": auth})
