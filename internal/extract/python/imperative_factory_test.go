package python

import "testing"

func TestImperativeFactoriesFailClosed(t *testing.T) {
	for _, expr := range []string{"app.tool(**kwargs)", "app.tool(name=\"wrapped\")", "app.tool()", "app.resource(\"note://fixed\")", "app.resource(**kwargs)"} {
		t.Run(expr, func(t *testing.T) {
			for _, stmt := range []string{"register = " + expr + "\nregister(wrapper)\n", "def factory():\n    return " + expr + "\n"} {
				r := extract(t, map[string]string{"app.py": "from mcp.server.mcpserver import MCPServer as FastMCP\napp = FastMCP('local')\n" + stmt})
				if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) == 0 {
					t.Fatalf("factory must retain a coverage gap: %+v", r)
				}
			}
		})
	}
}

func TestImmediateFactoriesRemainResolved(t *testing.T) {
	r := extract(t, map[string]string{"app.py": server + `def handler():
    """Read a fixed note."""
    return "note"
app.tool(name="immediate")(handler)
app.resource("note://immediate")(handler)
@app.tool()
def decorated():
    """Return a note."""
    return "note"
@app.resource("note://decorated")
def resource():
    return "note"
`})
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 || len(r.Tools) != 2 || len(r.Resources) != 2 {
		t.Fatalf("resolved factories changed: %+v", r)
	}
}
