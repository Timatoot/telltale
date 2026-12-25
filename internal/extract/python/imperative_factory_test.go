package python

import "testing"

func TestImperativeFactoriesFailClosed(t *testing.T) {
	for _, expr := range []string{"app.tool(**kwargs)", "app.tool(name=\"wrapped\")", "app.tool()", "app.resource(\"note://fixed\")", "app.resource(**kwargs)"} {
		t.Run(expr, func(t *testing.T) {
			for _, stmt := range []string{"register = " + expr + "\nregister(wrapper)\n", "def factory():\n    return " + expr + "\n"} {
				r := extract(t, map[string]string{"app.py": "from mcp.server.mcpserver import MCPServer as FastMCP\napp = FastMCP('local')\n" + stmt})
				if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) == 0 || r.UnresolvedRegistrations[0].Reason == "" {
					t.Fatalf("factory must fail closed with a coverage gap: %+v", r)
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
	toolNames := map[string]bool{r.Tools[0].Name: true, r.Tools[1].Name: true}
	if !toolNames["immediate"] || !toolNames["decorated"] {
		t.Fatalf("unexpected tool names: %+v", r.Tools)
	}
	resURIs := map[string]bool{r.Resources[0].URITemplate: true, r.Resources[1].URITemplate: true}
	if !resURIs["note://immediate"] || !resURIs["note://decorated"] {
		t.Fatalf("unexpected resource URIs: %+v", r.Resources)
	}
}
