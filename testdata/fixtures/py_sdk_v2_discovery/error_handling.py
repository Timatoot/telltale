from typing import Generic, TypeVar
from mcp.server.fastmcp import FastMCP

T = TypeVar("T")

class ErrorPreservingFastMCP(FastMCP[T], Generic[T]):
    pass
