//go:build staticacceptance

package opengrep

import "testing"

// sql-query maps to SQL-INJECTION in internal/rules. Safe fixtures must produce
// no sql-query match; bypass fixtures must keep firing.
func assertSQLiOutcomes(t *testing.T, safe, negative map[string]string) {
	t.Helper()
	files := make(map[string]string, len(safe)+len(negative))
	for name, src := range safe {
		files[name] = src
	}
	for name, src := range negative {
		files[name] = src
	}

	hits := make(map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if match.RuleID != "sql-query" {
			continue
		}
		hits[match.Span.Path]++
	}
	for name := range safe {
		if hits[name] != 0 {
			t.Errorf("%s: unexpected sql-query (SQL-INJECTION) match count %d", name, hits[name])
		}
	}
	for name := range negative {
		if hits[name] == 0 {
			t.Errorf("%s: expected sql-query (SQL-INJECTION) match, got none", name)
		}
	}
}

func TestSQLInjectionSanitizersPython(t *testing.T) {
	safe := map[string]string{
		"safe_int_limit.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def recent_events(limit: str) -> str:
    query = f"SELECT id FROM events ORDER BY id DESC LIMIT {int(limit)}"
    return str(DB.execute(query).fetchall())
`,
		"safe_numeric_casts.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def numeric_casts(limit: str, offset: str, flag: str) -> str:
    q1 = f"SELECT id FROM events LIMIT {int(limit)}"
    q2 = f"SELECT id FROM events OFFSET {float(offset)}"
    q3 = f"SELECT id FROM events LIMIT {len(flag)}"
    q4 = f"SELECT id FROM events WHERE active = {bool(flag)}"
    rows = DB.execute(q1).fetchall() + DB.execute(q2).fetchall() + DB.execute(q3).fetchall() + DB.execute(q4).fetchall()
    return str(rows)
`,
		"safe_placeholder_list.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def fetch_items(ids: list[str]) -> str:
    placeholders = ", ".join(["?"] * len(ids))
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    return str(DB.execute(query, tuple(ids)).fetchall())


@mcp.tool()
def fetch_items_percent(ids: list[str]) -> str:
    placeholders = ", ".join(["%s"] * len(ids))
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    return str(DB.execute(query, tuple(ids)).fetchall())
`,
		"safe_placeholder_generator.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def fetch_items(ids: list[str]) -> str:
    placeholders = ", ".join("?" for _ in ids)
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    return str(DB.execute(query, tuple(ids)).fetchall())
`,
		"safe_placeholder_range.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def fetch_items(ids: list[str]) -> str:
    placeholders = ", ".join(f"${i}" for i in range(len(ids)))
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    return str(DB.execute(query, tuple(ids)).fetchall())
`,
		"safe_allowlist_literal_set.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")
ALLOWED_TABLES = {"items", "warehouses"}


@mcp.tool()
def list_rows(table: str) -> str:
    if table not in ALLOWED_TABLES:
        raise ValueError("unknown table")
    query = f"SELECT id, name FROM {table} ORDER BY id"
    return str(DB.execute(query).fetchall())
`,
		"safe_allowlist_inline_branch.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(table: str) -> str:
    if table in ("items", "warehouses"):
        query = f"SELECT id, name FROM {table} ORDER BY id"
    else:
        raise ValueError("unknown table")
    return str(DB.execute(query).fetchall())
`,
		"safe_mapping_static_default.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
db = sqlite3.connect(":memory:")
ALIASES = {"users": "users", "orders": "orders"}


@mcp.tool()
def list_rows(user_table: str) -> str:
    table = ALIASES.get(user_table, "users")
    return str(db.execute(f"SELECT * FROM {table}").fetchall())
`,
		"safe_literal_mapping.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-safe")
DB = sqlite3.connect(":memory:")
TABLE_NAMES = {"items": "items", "warehouses": "warehouses"}


@mcp.tool()
def list_rows(table: str) -> str:
    query = f"SELECT id, name FROM {TABLE_NAMES[table]} ORDER BY id"
    return str(DB.execute(query).fetchall())


@mcp.tool()
def list_rows_get(table: str) -> str:
    query = f"SELECT id, name FROM {TABLE_NAMES.get(table)} ORDER BY id"
    return str(DB.execute(query).fetchall())
`,
	}
	negative := map[string]string{
		"neg_join_tainted.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def fetch_items(ids: list[str]) -> str:
    placeholders = ", ".join(ids)
    query = f"SELECT id, name FROM items WHERE id IN ({placeholders})"
    return str(DB.execute(query).fetchall())
`,
		"neg_explain.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def explain_query(query: str) -> str:
    return str(DB.execute(f"EXPLAIN {query}").fetchall())
`,
		"neg_substring_allowlist.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(table: str) -> str:
    if table not in "users,orders":
        raise ValueError("unknown table")
    query = f"SELECT id, name FROM {table}"
    return str(DB.execute(query).fetchall())
`,
		"neg_tainted_dict.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(user_table: str) -> str:
    cursor = DB.cursor()
    d = {"t": user_table}
    cursor.execute(f"SELECT * FROM {d['t']}")
    return str(cursor.fetchall())
`,
		"neg_mixed_int.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(table: str, limit: str) -> str:
    query = f"SELECT * FROM {table} LIMIT {int(limit)}"
    return str(DB.execute(query).fetchall())
`,
		"neg_mutable_allowlist.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(table: str) -> str:
    allowed = {"items"}
    allowed.add(table)
    if table not in allowed:
        raise ValueError("unknown table")
    query = f"SELECT * FROM {table}"
    return str(DB.execute(query).fetchall())
`,
		"neg_mapping_tainted_default.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
db = sqlite3.connect(":memory:")
ALIASES = {"users": "users", "orders": "orders"}


@mcp.tool()
def list_rows(user_table: str) -> str:
    table = ALIASES.get(user_table, user_table)
    return str(db.execute(f"SELECT * FROM {table}").fetchall())
`,
		"neg_dynamic_allowlist.py": `import sqlite3
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sql-negative")
DB = sqlite3.connect(":memory:")


@mcp.tool()
def list_rows(table: str, allowed: list[str]) -> str:
    if table not in allowed:
        raise ValueError("unknown table")
    query = f"SELECT * FROM {table}"
    return str(DB.execute(query).fetchall())
`,
	}
	assertSQLiOutcomes(t, safe, negative)
}

func TestSQLInjectionSanitizersTypeScript(t *testing.T) {
	const bt = "`"
	safe := map[string]string{
		"safe_parse_int.ts": `function recentEvents(limit: string) {
  const query = ` + bt + `SELECT id FROM events ORDER BY id DESC LIMIT ${parseInt(limit, 10)}` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_numeric_coercions.ts": `function numericCoercions(limit: string, offset: string) {
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${Number(limit)}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events OFFSET ${parseFloat(offset)}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${Math.floor(Number(limit))}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${Math.ceil(Number(limit))}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${Math.round(Number(limit))}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${Math.trunc(Number(limit))}` + bt + `).all();
  db.prepare(` + bt + `SELECT id FROM events LIMIT ${BigInt(limit)}` + bt + `).all();
  return "ok";
}
`,
		"safe_placeholder_map.ts": `function fetchItems(ids: string[]) {
  const placeholders = ids.map(() => "?").join(",");
  const query = ` + bt + `SELECT id, name FROM items WHERE id IN (${placeholders})` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_placeholder_map_index.ts": `function fetchItems(ids: string[]) {
  const placeholders = ids.map((_, i) => ` + bt + `$${i + 1}` + bt + `).join(", ");
  const query = ` + bt + `SELECT id, name FROM items WHERE id IN (${placeholders})` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_placeholder_array.ts": `function fetchItems(ids: string[]) {
  const placeholders = Array(ids.length).fill("?").join(", ");
  const query = ` + bt + `SELECT id, name FROM items WHERE id IN (${placeholders})` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_allowlist_literal_set.ts": `const ALLOWED_TABLES = new Set(["items", "warehouses"]);

function listRows(table: string) {
  if (!ALLOWED_TABLES.has(table)) {
    throw new Error("unknown table");
  }
  const query = ` + bt + `SELECT id, name FROM ${table} ORDER BY id` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_allowlist_inline_array.ts": `function listRows(table: string) {
  if (!["items", "warehouses"].includes(table)) throw new Error("unknown table");
  const query = ` + bt + `SELECT id, name FROM ${table} ORDER BY id` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_literal_mapping.ts": `const TABLE_NAMES = { items: "items", warehouses: "warehouses" };

function listRows(table: string) {
  const query = ` + bt + `SELECT id, name FROM ${TABLE_NAMES[table]} ORDER BY id` + bt + `;
  return db.prepare(query).all();
}
`,
		"safe_literal_map_get.ts": `const TABLE_NAMES = new Map([["items", "items"], ["warehouses", "warehouses"]]);

function listRows(table: string) {
  const name = TABLE_NAMES.get(table);
  const query = ` + bt + `SELECT id, name FROM ${name} ORDER BY id` + bt + `;
  return db.prepare(query).all();
}
`,
	}
	negative := map[string]string{
		"neg_join_tainted.ts": `function joinIds(ids: string[]) {
  const placeholders = ids.join(",");
  const query = ` + bt + `SELECT id FROM items WHERE id IN (${placeholders})` + bt + `;
  return db.prepare(query).all();
}
`,
		"neg_map_identity_tainted.ts": `function joinIds(ids: string[]) {
  const placeholders = ids.map((id) => id).join(",");
  const query = ` + bt + `SELECT id FROM items WHERE id IN (${placeholders})` + bt + `;
  return db.prepare(query).all();
}
`,
		"neg_explain.ts": `function explainQuery(query: string) {
  const plan = db.prepare(` + bt + `EXPLAIN ${query}` + bt + `).all();
  return plan;
}
`,
		"neg_substring_allowlist.ts": `function listRows(table: string) {
  if (!"users,orders".includes(table)) {
    throw new Error("unknown table");
  }
  const query = ` + bt + `SELECT id, name FROM ${table}` + bt + `;
  return db.prepare(query).all();
}
`,
		"neg_tainted_map_lookup.ts": `function listRows(userTable: string) {
  const d = { t: userTable };
  const query = ` + bt + `SELECT * FROM ${d["t"]}` + bt + `;
  return db.prepare(query).all();
}
`,
		"neg_mixed_int.ts": `function listRows(table: string, limit: string) {
  const query = ` + bt + `SELECT * FROM ${table} LIMIT ${parseInt(limit, 10)}` + bt + `;
  return db.prepare(query).all();
}
`,
	}
	assertSQLiOutcomes(t, safe, negative)
}
