import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("events-demo")
DB = sqlite3.connect(":memory:")

@mcp.tool()
def recent_events(limit: str) -> str:
    safe_limit = int(limit)
    query = f"SELECT id, kind FROM events ORDER BY id DESC LIMIT {safe_limit}"
    rows = DB.execute(query).fetchall()
    return str(rows)

if __name__ == "__main__":
    mcp.run()
