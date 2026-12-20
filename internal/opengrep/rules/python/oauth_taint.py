import json
import urllib.parse
from urllib.parse import urlparse, urlencode
from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
import jwt
import requests

ALLOWED_REDIRECTS = {"https://app.example.com/callback"}
AUTHORIZE_URL = "https://idp.example.com/oauth2/authorize"
PENDING = {}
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


async def safe_allowlist_with_intermediate(request: Request, client, state: str):
    target = request.query_params.get("redirect_uri")
    if target not in client.redirect_uris:
        return None
    query = urlencode({"state": state})
    # ok: oauth-open-redirect
    return RedirectResponse(f"{target}?{query}")


def safe_abort_allowlist_with_intermediate(next: str, state: str):
    from flask import abort
    if next not in ALLOWED_REDIRECTS:
        abort(400)
    query = urlencode({"state": state})
    # ok: oauth-open-redirect
    return RedirectResponse(f"{next}?{query}")


def safe_parsed_host_with_intermediate(redirect_uri: str, state: str):
    parsed = urlparse(redirect_uri)
    if parsed.hostname not in {"app.example.com"}:
        return None
    query = urlencode({"state": state})
    # ok: oauth-open-redirect
    return RedirectResponse(f"{redirect_uri}?{query}")


def safe_urlencode_fixed_authorize_url(redirect_uri: str, state: str = ""):
    params = urlencode({"redirect_uri": redirect_uri, "state": state})
    # ok: oauth-open-redirect
    return RedirectResponse(f"{AUTHORIZE_URL}?{params}", status_code=302)


def safe_qualified_urlencode_fixed_authorize_url(redirect_uri: str):
    params = urllib.parse.urlencode({"redirect_uri": redirect_uri})
    # ok: oauth-open-redirect
    return RedirectResponse(f"{AUTHORIZE_URL}?{params}", status_code=302)


def vuln_tainted_base_with_urlencode(redirect_uri: str, code: str):
    # ruleid: oauth-open-redirect
    return RedirectResponse(f"{redirect_uri}?{urlencode({'code': code})}", status_code=302)


def vuln_tainted_base_with_query_var(redirect_uri: str):
    params = urlencode({"code": "fixture"})
    # ruleid: oauth-open-redirect
    return RedirectResponse(f"{redirect_uri}?{params}", status_code=302)


async def vuln_request_json_payload(request: Request):
    body = await request.json()
    # ruleid: oauth-open-redirect
    return RedirectResponse(body["redirect_uri"])


async def vuln_request_json_payload_inline(request: Request):
    # ruleid: oauth-open-redirect
    return RedirectResponse((await request.json())["redirect_uri"])


def vuln_reassigned_after_allowlist_guard(redirect_uri: str, request: Request):
    if redirect_uri not in ALLOWED_REDIRECTS:
        return None
    redirect_uri = request.query_params["redirect_uri"]
    # ruleid: oauth-open-redirect
    return RedirectResponse(redirect_uri)


def vuln_optional_guard(redirect_uri: str, enabled: bool):
    if enabled and redirect_uri not in ALLOWED_REDIRECTS:
        return None
    # ruleid: oauth-open-redirect
    return RedirectResponse(redirect_uri)


def safe_pending_transaction_lookup(pending_token: str):
    data = json.loads(pending_token)
    txn = PENDING[data["txn_id"]]
    # ok: oauth-open-redirect
    return RedirectResponse(f"{txn['redirect_uri']}?code=fixture")


def _select_allowed_redirect(redirect_uri: str, allowed):
    return redirect_uri if redirect_uri in allowed else None


def _select_allowed_redirect_reversed(redirect_uri: str, allowed):
    return None if redirect_uri not in allowed else redirect_uri


def safe_ternary_allowlist_inline(redirect_uri: str, allowed):
    validated = redirect_uri if redirect_uri in allowed else None
    if validated is None:
        return None
    # ok: oauth-open-redirect
    return RedirectResponse(validated)


def safe_ternary_allowlist_helper(client_id: str, redirect_uri: str, clients):
    allowed = clients.get(client_id, [])
    validated = _select_allowed_redirect(redirect_uri, allowed)
    if validated is None:
        return None
    # ok: oauth-open-redirect
    return RedirectResponse(f"{validated}?code=fixture")


def safe_ternary_allowlist_reversed(redirect_uri: str, allowed):
    validated = _select_allowed_redirect_reversed(redirect_uri, allowed)
    if validated is None:
        return None
    # ok: oauth-open-redirect
    return RedirectResponse(validated)


def vuln_wrong_ternary_branch(redirect_uri: str, other: str, allowed):
    validated = redirect_uri if other in allowed else None
    if validated is None:
        return None
    # ruleid: oauth-open-redirect
    return RedirectResponse(validated)


def _identity_redirect(value: str):
    return value


def vuln_opaque_identity_helper(redirect_uri: str):
    validated = _identity_redirect(redirect_uri)
    if validated is None:
        return None
    # ruleid: oauth-open-redirect
    return RedirectResponse(validated)
