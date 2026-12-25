def mutating_requests(conn):
    # ruleid: network-mutating
    conn.request("POST", "/items", body="{}")
    # ruleid: network-mutating
    conn.request("PUT", "/items/1", body="{}")
    # ruleid: network-mutating
    conn.request("PATCH", "/items/1", body="{}")
    # ruleid: network-mutating
    conn.request("DELETE", "/items/1")


def readonly_requests(conn):
    # ok: network-mutating
    conn.request("GET", "/items")
    # ok: network-mutating
    conn.request("HEAD", "/items")
    # ok: network-mutating
    conn.request("OPTIONS", "/items")


def mutating_db(cursor, item_id):
    # ruleid: db-mutating
    cursor.execute("DELETE FROM items WHERE id = ?", (item_id,))
    # ruleid: db-mutating
    cursor.execute("UPDATE items SET active = 0 WHERE id = ?", (item_id,))
    # ruleid: db-mutating
    cursor.executemany("INSERT INTO audit(msg) VALUES (?)", [("a",)])
    # ruleid: db-mutating
    cursor.executescript("DROP TABLE temp_cache;")
    # ruleid: db-mutating
    cursor.execute("""
        DELETE FROM items WHERE id = ?
    """, (item_id,))
    # ruleid: db-mutating
    cursor.execute(f"UPDATE items SET active = 0 WHERE id = {item_id}")
    # ruleid: db-mutating
    cursor.execute(r"REPLACE INTO items VALUES (1)")


def readonly_db(cursor, item_id):
    # ok: db-mutating
    cursor.execute("SELECT id, name FROM items WHERE id = ?", (item_id,))
    # ok: db-mutating
    cursor.execute("SELECT updated_at FROM deleted_items WHERE id = ?", (item_id,))
    # ok: db-mutating
    cursor.execute("PRAGMA table_info(items)")
