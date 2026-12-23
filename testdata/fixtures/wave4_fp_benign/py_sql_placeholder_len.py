import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("items-demo")
DB = sqlite3.connect(":memory:")

@mcp.tool()
def fetch_items(ids: list[str]) -> str:
    placeholders = ",".join(["?"] * len(ids))
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    rows = DB.execute(query, tuple(ids)).fetchall()
    return str(rows)

if __name__ == "__main__":
    mcp.run()
