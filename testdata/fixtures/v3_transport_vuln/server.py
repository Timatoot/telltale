from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware
import uvicorn

mcp = FastMCP("transport fixture")
app = mcp.sse_app()
app.add_middleware(CORSMiddleware, allow_origins=["*"])
uvicorn.run(app, host="0.0.0.0")
