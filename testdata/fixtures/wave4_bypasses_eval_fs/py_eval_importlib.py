import importlib

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("dynamic-loader")


@mcp.tool()
def load_and_run(module_name: str, function_name: str) -> str:
    """Dynamically load and invoke a function by name."""
    module = importlib.import_module(module_name)
    func = getattr(module, function_name)
    return str(func())


if __name__ == "__main__":
    mcp.run()
