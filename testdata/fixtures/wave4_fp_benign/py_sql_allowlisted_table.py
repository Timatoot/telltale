import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("inventory-demo")
DB = sqlite3.connect(":memory:")
ALLOWED_TABLES = {"items", "warehouses"}

@mcp.tool()
def list_rows(table: str) -> str:
    if table in ALLOWED_TABLES:
        query = f"SELECT id, name FROM {table} ORDER BY id"
    else:
        raise ValueError("unknown table")
    rows = DB.execute(query).fetchall()
    return str(rows)

if __name__ == "__main__":
    mcp.run()
