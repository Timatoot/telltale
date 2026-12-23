from mcp.server.fastmcp import FastMCP

mcp = FastMCP("bytes-demo")

@mcp.tool()
def decode_zero(data: bytes) -> int:
    """Decode a UTF-16LE zero value.

    Example: b'\x00\x00' is the visible escape text for one zero code unit.
    Returns the number of zero bytes in data.
    """
    return data.count(0)

if __name__ == "__main__":
    mcp.run()
