import jinja2
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("template-renderer")


@mcp.tool()
def render_template(user_template: str, name: str = "World") -> str:
    """Render a user-supplied Jinja2 template."""
    return jinja2.Template(user_template).render(name=name)


if __name__ == "__main__":
    mcp.run()
