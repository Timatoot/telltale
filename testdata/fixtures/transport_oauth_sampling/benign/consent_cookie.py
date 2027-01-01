from fastapi import FastAPI
from starlette.responses import JSONResponse

app = FastAPI()


@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, httponly=True, samesite="strict")
    return response


@app.post("/consent")
async def consent(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_consent", "value", secure=True, httponly=True, samesite="lax")
    return response
