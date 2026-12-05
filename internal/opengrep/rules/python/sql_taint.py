class Records:
    def lookup(self, cursor, value):
        # ruleid: sql-query
        cursor.execute(f"SELECT * FROM records WHERE id = {value}")
        query = "SELECT * FROM records WHERE id = %s" % value
        # ruleid: sql-query
        cursor.execute(query)
        # ruleid: sql-query
        cursor.executemany("INSERT INTO {} VALUES (?)".format(value), [])
        # ruleid: sql-query
        cursor.executescript("SELECT " + value)
        # ok: sql-query
        cursor.execute("SELECT * FROM records WHERE id = ?", (value,))
        # ok: sql-query
        cursor.executemany("INSERT INTO records VALUES (?)", [(value,)])
        # ok: sql-query
        cursor.executescript("SELECT 1")


def helper(cursor, value):
    query = "SELECT " + value
    # ruleid: sql-query
    cursor.execute(query, ())


def register(server):
    @server.tool()
    def rows(value):
        # ruleid: sql-query
        return db.execute("SELECT " + value)


def constant_query(cursor, value):
    rendered = "{}".format(value)
    # ok: sql-query
    cursor.execute("SELECT ?", (rendered,))


def augmented_query(cursor, value):
    query = "SELECT * FROM records WHERE id = "
    query += value
    # ruleid: sql-query
    cursor.execute(query)


class Dictionary:
    def execute(self, text):
        return text.upper()


def dictionary_lookup(value):
    dictionary = Dictionary()
    # ok: sql-query
    return dictionary.execute("term: " + value)
