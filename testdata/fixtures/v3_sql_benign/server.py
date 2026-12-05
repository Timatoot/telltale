import sqlite3
db = sqlite3.connect(":memory:")
from mcp.server.fastmcp import FastMCP

app = FastMCP("static fixture")

@app.tool()
def lookup(value: str):
    """Local fixture operation."""
    return db.execute("SELECT * FROM records WHERE id = ?", (value,))
