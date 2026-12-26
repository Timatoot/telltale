from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cli", auth=object())
args = ["fastmcp", "run", "server.py", "--allowed-hosts", "*"]
mcp.run(transport="streamable-http", host="127.0.0.1")
