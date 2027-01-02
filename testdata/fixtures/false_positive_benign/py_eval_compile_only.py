from mcp.server.fastmcp import FastMCP

mcp = FastMCP("syntax-demo")

@mcp.tool()
def check_python_syntax(code: str) -> str:
    """Check Python syntax without executing the code."""
    try:
        compile(code, "<string>", "exec")
    except SyntaxError as exc:
        return f"syntax error: {exc}"
    return "ok"

if __name__ == "__main__":
    mcp.run()
