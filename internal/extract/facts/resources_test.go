package facts

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestResourceIDsNew(t *testing.T) {
	t.Parallel()
	var ids ResourceIDs
	loc := model.Location{Path: "server.py", StartLine: 5}

	uri1 := "file://{+path}/items/{id}"
	name1 := "items"
	r1 := ids.New(model.LangPython, "server.py", &name1, &uri1, &loc, false)
	if r1.ResourceID != "res:py:server.py:file://{+path}/items/{id}" ||
		r1.Name != "items" || r1.URITemplate != uri1 ||
		!slices.Equal(r1.Parameters, []string{"id", "path"}) {
		t.Fatalf("r1 = %+v", r1)
	}

	// Duplicate URI gets #2 suffix; readRequest adds "uri" parameter.
	r2 := ids.New(model.LangPython, "server.py", &name1, &uri1, &loc, true)
	if r2.ResourceID != "res:py:server.py:file://{+path}/items/{id}#2" ||
		!slices.Equal(r2.Parameters, []string{"id", "path", "uri"}) {
		t.Fatalf("r2 = %+v", r2)
	}

	// Unsupported RFC 6570 operators (?query) are ignored as template variables.
	uriUnsupported := "file://{?query}/{good.name}"
	r3 := ids.New(model.LangTypeScript, "server.ts", nil, &uriUnsupported, &loc, false)
	if !slices.Equal(r3.Parameters, []string{"good.name"}) {
		t.Fatalf("r3 params = %v, want [good.name]", r3.Parameters)
	}

	// Empty or nil name/uri produces unknown ?1 / ?2 ordinals.
	empty := ""
	u1 := ids.New(model.LangPython, "server.py", &empty, nil, &loc, false)
	u2 := ids.New(model.LangPython, "server.py", nil, &empty, &loc, false)
	if u1.ResourceID != "res:py:server.py:?1" || u2.ResourceID != "res:py:server.py:?2" {
		t.Fatalf("unknown IDs: %q, %q", u1.ResourceID, u2.ResourceID)
	}
}

func TestResourceBranchesAddMergeLookupAndBudget(t *testing.T) {
	t.Parallel()
	locA := &model.Location{Path: "a.py", StartLine: 10}
	locB := &model.Location{Path: "a.py", StartLine: 20}
	locPref := &model.Location{Path: "a.py", StartLine: 30}

	var b ResourceBranches
	b.Add("doc://one", false, locA)
	b.Add("db://", true, locPref)

	rem := 100
	if got := b.Lookup("doc://one", &rem); got != locA {
		t.Fatalf("exact lookup = %+v, want %+v", got, locA)
	}
	if got := b.Lookup("db://users", &rem); got != locPref {
		t.Fatalf("prefix lookup = %+v, want %+v", got, locPref)
	}

	// Overlapping exact + prefix match must be treated as ambiguous (nil).
	b.Add("db://exact", false, locB)
	if got := b.Lookup("db://exact", &rem); got != nil {
		t.Fatalf("ambiguous exact+prefix lookup = %+v, want nil", got)
	}

	// Merging a colliding exact key into another branch table turns it ambiguous (nil).
	var other ResourceBranches
	other.Add("doc://one", false, locB)
	b.MergeFrom(&other)
	if got := b.Lookup("doc://one", &rem); got != nil {
		t.Fatalf("colliding merged key = %+v, want nil", got)
	}

	// Exhausted budget fails closed to nil.
	zeroBudget := 0
	if got := b.Lookup("db://users", &zeroBudget); got != nil {
		t.Fatalf("exhausted budget lookup = %+v, want nil", got)
	}
}

func TestTransportMiddlewareOnlyNestedAuthImport(t *testing.T) {
	t.Parallel()
	// Regression tests for facts/transports.go middlewareOnly BFS:
	// server.ts -> router.ts (middleware) -> auth.ts (exported middleware/factory).
	for _, tc := range []struct {
		name     string
		callEdge bool // true => MiddlewareCall, false => MiddlewareImport
		mark     string
		wantAuth bool
	}{
		{name: "imported auth middleware", callEdge: false, mark: "middleware", wantAuth: true},
		{name: "called auth middleware factory", callEdge: true, mark: "factory", wantAuth: true},
		{name: "uncalled factory via import stays unauthenticated", callEdge: false, mark: "factory", wantAuth: false},
		{name: "called non-factory middleware stays unauthenticated", callEdge: true, mark: "middleware", wantAuth: false},
		{name: "non-auth middleware stays unauthenticated", callEdge: false, mark: "none", wantAuth: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var app TransportIndex
			app.Declare(1, "streamable_http", model.Location{Path: "server.ts", StartLine: 10})
			app.MiddlewareImport(1, TransportSymbol{File: "router.ts", Name: "applyMiddleware"})

			var router TransportIndex
			sym := TransportSymbol{File: "auth.ts", Name: "requireAuth"}
			if tc.callEdge {
				router.MiddlewareCall(1, sym)
			} else {
				router.MiddlewareImport(1, sym)
			}
			router.Export("applyMiddleware", 1, false)

			var auth TransportIndex
			auth.Export("requireAuth", 1, false)
			switch tc.mark {
			case "middleware":
				auth.MarkAuthMiddleware("requireAuth")
			case "factory":
				auth.MarkAuthMiddlewareFactory("requireAuth")
			}

			rem := 10000
			got := LinkTransports(t.Context(), []TransportModuleSummary{
				app.ExportSummary("server.ts", model.LangTypeScript),
				router.ExportSummary("router.ts", model.LangTypeScript),
				auth.ExportSummary("auth.ts", model.LangTypeScript),
			}, &rem)
			if len(got) != 1 || got[0].AuthDetected != tc.wantAuth {
				t.Fatalf("%s: AuthDetected=%v (want %v), got=%+v", tc.name, len(got) == 1 && got[0].AuthDetected, tc.wantAuth, got)
			}
		})
	}
}
