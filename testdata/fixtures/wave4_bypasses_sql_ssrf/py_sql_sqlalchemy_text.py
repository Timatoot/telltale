from mcp.server.fastmcp import FastMCP
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from db import find_items

mcp = FastMCP("items-server")
engine = create_engine("sqlite:///items.db")
SessionLocal = sessionmaker(bind=engine)


@mcp.tool()
def search_items(name: str) -> list[str]:
    """Return items matching the given name."""
    with SessionLocal() as session:
        return find_items(session, name)


if __name__ == "__main__":
    mcp.run()
