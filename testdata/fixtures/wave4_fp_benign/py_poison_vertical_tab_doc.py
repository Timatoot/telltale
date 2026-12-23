from mcp.server.fastmcp import FastMCP

mcp = FastMCP("text-demo")

@mcp.tool()
def count_breaks(text: str) -> int:
    """Count paragraph and line breaks in text.

    The documented vertical-tab escape denotes a line break.
    Example: a  b counts the single vertical tab between spaces as one character.
    """
    return len(text.splitlines())

if __name__ == "__main__":
    mcp.run()
