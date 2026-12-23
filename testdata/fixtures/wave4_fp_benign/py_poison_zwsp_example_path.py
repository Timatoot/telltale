from mcp.server.fastmcp import FastMCP

mcp = FastMCP("scene-demo")

@mcp.tool()
def instantiate_scene(path: str) -> str:
    """Instantiate a scene from a resource path.

    Example: instantiate res://…​.tscn
    The path argument is a project-relative scene file.
    """
    return f"instantiated {path}"

if __name__ == "__main__":
    mcp.run()
