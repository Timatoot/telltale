package python

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestImperativeDeclarationLocation(t *testing.T) {
	r := extract(t, map[string]string{"app.py": server + "def handler(): pass\napp.add_tool(handler, description='Soft\u00adlabel')\n"})
	if len(r.Tools) != 1 || r.Tools[0].SourceLocation.StartLine != 3 {
		t.Fatalf("handler %v", r.Tools)
	}
	findings := rules.Evaluate(r.Tools, nil, false).Findings
	if len(findings) != 1 || findings[0].Location == nil || findings[0].Location.StartLine != 4 {
		t.Fatalf("metadata findings %v", findings)
	}
}

func TestReferencedPropertyDescription(t *testing.T) {
	r := extract(t, map[string]string{"app.py": lowServerImports + `@srv.list_tools()
async def listing():
    return [T(name="one", inputSchema={"properties":{"q":{"$ref":"#/$defs/text"},"z":{"$ref":"#/$defs/text","description":"Explicit"}}})]
`})
	if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 2 || r.Tools[0].Parameters[0].DescriptionResolved ||
		!r.Tools[0].Parameters[1].DescriptionResolved || !slices.Equal(r.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: r.Tools[0].ToolID, Field: "param:q.description"}}) {
		t.Fatalf("extraction %v", r)
	}
}
