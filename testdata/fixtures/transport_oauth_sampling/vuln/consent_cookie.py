from fastapi import FastAPI
from starlette.responses import JSONResponse

app = FastAPI()


@app.get("/authorize")
async def authorize_missing_host(request):
    response = JSONResponse({})
    response.set_cookie("oauth_state", "value", secure=True, httponly=True, samesite="strict")
    return response


@app.get("/consent")
async def consent_missing_secure(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", httponly=True, samesite="lax")
    return response


@app.get("/authorize")
async def authorize_missing_httponly(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, samesite="lax")
    return response


@app.get("/consent")
async def consent_missing_samesite(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, httponly=True)
    return response
