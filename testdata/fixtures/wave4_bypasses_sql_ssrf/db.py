from sqlalchemy import text
from sqlalchemy.orm import Session


def find_items(session: Session, name: str) -> list[str]:
    stmt = text(f"SELECT * FROM items WHERE name = '{name}'")
    return session.scalars(stmt).all()
