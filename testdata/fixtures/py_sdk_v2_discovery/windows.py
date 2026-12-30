from mcp.server.fastmcp import FastMCP
from tools import register_all

mcp = FastMCP("windows")
register_all(mcp)
