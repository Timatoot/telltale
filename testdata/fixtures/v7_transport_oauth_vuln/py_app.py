from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware
from py_routes import mcp_router

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)
app.include_router(mcp_router)
