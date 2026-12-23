import functools
from collections.abc import Callable
from typing import TypeVar

from mcp.server.fastmcp import FastMCP

F = TypeVar('F', bound=Callable[..., object])


class BaseMCPServer:
    def __init__(self, name: str) -> None:
        self._mcp = FastMCP(name)
        self._tool = self._mcp.tool
        self._registered: dict[str, Callable[..., object]] = {}

    def register(self, fn: F | None = None, *, name: str | None = None, description: str | None = None):
        def decorator(func: F) -> F:
            @functools.wraps(func)
            def wrapper(*args: object, **kwargs: object) -> object:
                return func(*args, **kwargs)

            self._tool(name=name, description=description)(wrapper)
            self._registered[func.__name__] = wrapper
            return wrapper  # type: ignore[return-value]

        return decorator(fn) if fn is not None else decorator

    def run(self, transport: str = 'stdio') -> None:
        self._mcp.run(transport=transport)  # type: ignore[arg-type]
