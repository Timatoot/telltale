from urllib.parse import urlparse
from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
import jwt
import requests

ALLOWED_REDIRECTS = {"https://app.example.com/callback"}
bearer = HTTPBearer()


async def vuln_authorize_query(request: Request):
    target = request.query_params.get("redirect_uri")
    # ruleid: oauth-open-redirect
    return RedirectResponse(target)


async def vuln_authorize_param(redirect_uri: str, code: str):
    # ruleid: oauth-open-redirect
    return RedirectResponse(f"{redirect_uri}?code={code}")


async def vuln_location_header(request: Request, response):
    cb = request.query_params["callback"]
    # ruleid: oauth-open-redirect
    response.headers["Location"] = cb
    return response


async def safe_authorize_allowlist(request: Request, client):
    target = request.query_params.get("redirect_uri")
    if target not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="invalid redirect_uri")
    # ok: oauth-open-redirect
    return RedirectResponse(target)


async def safe_authorize_host_check(redirect_uri: str):
    if urlparse(redirect_uri).hostname not in {"app.example.com"}:
        raise HTTPException(status_code=400, detail="invalid host")
    # ok: oauth-open-redirect
    return RedirectResponse(redirect_uri)


async def safe_authorize_prefix(request: Request):
    target = request.query_params.get("next")
    if not target.startswith("https://app.example.com/"):
        return None
    # ok: oauth-open-redirect
    return RedirectResponse(target)


async def vuln_token_passthrough_header(request: Request):
    auth = request.headers.get("Authorization")
    # ruleid: oauth-token-passthrough
    return requests.get("https://downstream.example.com/api", headers={"Authorization": auth})


async def vuln_token_passthrough_dict_var(request: Request):
    token = request.headers["authorization"]
    hdrs = {"Authorization": token}
    # ruleid: oauth-token-passthrough
    return httpx.get("https://downstream.example.com/api", headers=hdrs)


async def vuln_token_passthrough_bearer(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    # ruleid: oauth-token-passthrough
    return requests.post("https://downstream.example.com/api", headers={"Authorization": f"Bearer {creds.credentials}"})


async def safe_token_reminted(request: Request, secret: str):
    _ = request.headers.get("Authorization")
    downstream = jwt.encode({"sub": "svc"}, secret, algorithm="HS256")
    # ok: oauth-token-passthrough
    return requests.get("https://downstream.example.com/api", headers={"Authorization": f"Bearer {downstream}"})


async def safe_token_exchanged(request: Request):
    inbound = request.headers.get("Authorization")
    exchanged = exchange_token(inbound)
    # ok: oauth-token-passthrough
    return httpx.get("https://downstream.example.com/api", headers={"Authorization": f"Bearer {exchanged}"})


async def next_parameter(next: str):
    # ruleid: oauth-open-redirect
    return RedirectResponse(next)


def callback_parameter(callback: str):
    # ruleid: oauth-open-redirect
    return RedirectResponse(callback)


def abort_allowlist(next: str):
    from flask import abort
    if next not in ALLOWED_REDIRECTS:
        abort(400)
    # ok: oauth-open-redirect
    return RedirectResponse(next)


def opaque_abort(next: str, abort):
    if next not in ALLOWED_REDIRECTS:
        abort(400)
    # ruleid: oauth-open-redirect
    return RedirectResponse(next)


def client_header_config(request, session):
    token = request.headers.get("authorization")
    # ruleid: oauth-token-passthrough
    httpx.Client(headers={"Authorization": token})
    # ruleid: oauth-token-passthrough
    httpx.AsyncClient(headers={"Authorization": token})
    # ruleid: oauth-token-passthrough
    session.headers["Authorization"] = token
    # ok: oauth-token-passthrough
    httpx.Client(headers={"Authorization": "fixture"})
