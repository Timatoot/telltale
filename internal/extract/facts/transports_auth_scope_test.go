package facts

import (
	"context"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestPathPrefixCovers(t *testing.T) {
	for _, tc := range []struct {
		prefix, target string
		want           bool
	}{
		{"/", "/mcp", true},
		{"/mcp", "/mcp", true},
		{"/mcp", "/mcp/v1", true},
		{"/mcp/", "/mcp/v1", true},
		{"/health", "/mcp", false},
		{"/mcp2", "/mcp", false},
		{"/mcp", "/mcp2", false},
		{"/mcp/v1", "/mcp", false},
		{"mcp", "/mcp", false},
	} {
		if got := PathPrefixCovers(tc.prefix, tc.target); got != tc.want {
			t.Errorf("PathPrefixCovers(%q, %q) = %v, want %v", tc.prefix, tc.target, got, tc.want)
		}
	}
}

func TestLinkTransportsAuthMiddlewareSummaries(t *testing.T) {
	ctx := context.Background()
	loc := model.Location{Path: "server.ts", StartLine: 10}
	link := func(t *testing.T, summaries ...TransportModuleSummary) []model.TransportFact {
		t.Helper()
		remaining := 64 << 10
		return LinkTransports(ctx, summaries, &remaining)
	}
	const gateFile, factoryFile, serverFile = "gate.ts", "factory.ts", "server.ts"

	t.Run("exports serialize direct and factory auth middleware flags", func(t *testing.T) {
		var direct TransportIndex
		direct.Options(1)
		direct.Export("gate", 1, false)
		direct.MarkAuthMiddleware("gate")
		directSummary := direct.ExportSummary(gateFile, model.LangTypeScript)
		exp := directSummary.Exports["gate"]
		if !exp.AuthMiddleware || exp.AuthMiddlewareFactory {
			t.Fatalf("direct export = %+v", exp)
		}

		var factory TransportIndex
		factory.Options(1)
		factory.Export("makeGate", 1, false)
		factory.MarkAuthMiddlewareFactory("makeGate")
		factorySummary := factory.ExportSummary(factoryFile, model.LangTypeScript)
		exp = factorySummary.Exports["makeGate"]
		if exp.AuthMiddleware || !exp.AuthMiddlewareFactory {
			t.Fatalf("factory export = %+v", exp)
		}
	})

	gateSummary := func() TransportModuleSummary {
		var gate TransportIndex
		gate.Options(1)
		gate.Export("gate", 1, false)
		gate.MarkAuthMiddleware("gate")
		return gate.ExportSummary(gateFile, model.LangTypeScript)
	}
	factorySummary := func() TransportModuleSummary {
		var factory TransportIndex
		factory.Options(1)
		factory.Export("makeGate", 1, false)
		factory.MarkAuthMiddlewareFactory("makeGate")
		return factory.ExportSummary(factoryFile, model.LangTypeScript)
	}

	t.Run("direct imported middleware propagates auth through inherited scope", func(t *testing.T) {
		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.MiddlewareImport(1, TransportSymbol{File: gateFile, Name: "gate"})
		app.Declare(2, "streamable_http", loc)
		app.Inherit(2, 1)
		got := link(t, gateSummary(), app.ExportSummary(serverFile, model.LangTypeScript))
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("got %+v, want authenticated transport", got)
		}
	})

	t.Run("imported zero or literal arg factory call propagates auth", func(t *testing.T) {
		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.MiddlewareCall(1, TransportSymbol{File: factoryFile, Name: "makeGate"})
		app.Declare(2, "streamable_http", loc)
		app.Inherit(2, 1)
		got := link(t, factorySummary(), app.ExportSummary(serverFile, model.LangTypeScript))
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("got %+v, want authenticated transport", got)
		}
	})

	t.Run("uncalled factory symbol and non-factory call do not auth", func(t *testing.T) {
		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.MiddlewareImport(1, TransportSymbol{File: factoryFile, Name: "makeGate"})
		app.Declare(2, "streamable_http", loc)
		app.Inherit(2, 1)
		got := link(t, factorySummary(), app.ExportSummary(serverFile, model.LangTypeScript))
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("uncalled factory: %+v", got)
		}

		var appCall TransportIndex
		appCall.MarkExpressOrNode(1)
		appCall.MiddlewareCall(1, TransportSymbol{File: gateFile, Name: "gate"})
		appCall.Declare(2, "streamable_http", loc)
		appCall.Inherit(2, 1)
		got = link(t, gateSummary(), appCall.ExportSummary(serverFile, model.LangTypeScript))
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("non-factory call: %+v", got)
		}
	})

	t.Run("auth middleware on unrelated scope does not spread to disjoint route", func(t *testing.T) {
		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.MiddlewareImport(1, TransportSymbol{File: gateFile, Name: "gate"})
		app.Declare(2, "streamable_http", loc)
		// Scope 2 intentionally does not inherit auth scope 1.
		got := link(t, gateSummary(), app.ExportSummary(serverFile, model.LangTypeScript))
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("disjoint route inherited auth: %+v", got)
		}
	})
}
