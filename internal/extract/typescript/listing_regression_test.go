package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestConditionalListingReturns(t *testing.T) {
	r := extractSource(t, "app.ts", lowSetup+`s.setRequestHandler(types.ListToolsRequestSchema, () => {
  function inner() { return {tools: [{name:"nested",inputSchema:{}}]}; }
  if (flag) { return {tools:[{name:"early",inputSchema:{}}]}; }
  if (other) return unknown();
  return {tools:[{name:"last",inputSchema:{}}]};
});
`)
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"early", "last"}) || !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool { return g.Reason == "unresolved_listing" }) {
		t.Fatalf("names %v, gaps %v", names, r.UnresolvedRegistrations)
	}
}

func TestReassignedServerField(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`class Wrapper {
  srv = new MCP({});
  setup() {
    this.srv.tool("first", () => 1);
    this.srv = other;
    this.srv.tool("unrelated", () => 1);
    this.srv = new MCP({});
    this.srv.tool("second", () => 1);
    this.srv = other;
  }
  anotherMethod() {
    this.srv.tool("third", () => 1);
    this.srv += unrelated;
    this.srv.tool("unrelated", () => 1);
  }
}`)
	if len(r.Tools) != 3 || r.Tools[0].Name != "first" || r.Tools[1].Name != "second" || r.Tools[2].Name != "third" {
		t.Fatalf("tools %v", r.Tools)
	}
}

func TestConstructorServerFieldOrder(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`class Wrapper {
  constructor(injected: MCP) {
    this.stale = unrelated;
    this.valid = injected;
  }
  stale = new MCP({});
  valid: MCP;
  register() {
    this.stale.tool("unrelated", () => 1);
    this.valid.tool("registered", () => 1);
  }
}`)
	if len(r.Tools) != 1 || r.Tools[0].Name != "registered" {
		t.Fatalf("tools %v", r.Tools)
	}
}

func TestReferencedPropertyDescription(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`s.registerTool("one", {inputSchema:{type:"object",properties:{
    q:{$ref:"#/$defs/text"}, z:{$ref:"#/$defs/text",description:"Explicit"}
  }}}, () => 1);`)
	if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 2 || r.Tools[0].Parameters[0].DescriptionResolved ||
		!r.Tools[0].Parameters[1].DescriptionResolved || !slices.Equal(r.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: r.Tools[0].ToolID, Field: "param:q.description"}}) {
		t.Fatalf("extraction %v", r)
	}
}
