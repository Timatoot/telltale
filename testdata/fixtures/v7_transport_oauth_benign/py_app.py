from fastapi import Depends, FastAPI
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from py_auth import bearer
from py_routes import mcp_router

app = FastAPI()
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.add_middleware(CORSMiddleware, allow_origins=["https://app.fixture.invalid"], allow_credentials=True)
app.include_router(mcp_router, dependencies=[Depends(bearer)])
