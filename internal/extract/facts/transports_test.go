package facts

import (
	"context"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestLinkTransportsCrossFileAndIsolation(t *testing.T) {
	t.Run("routes -> app -> index three-file chain", func(t *testing.T) {
		var routes TransportIndex
		routes.Declare(10, "streamable_http", model.Location{Path: "routes.ts", StartLine: 5})
		routes.Inherit(10, 1) // route inherits from mcpRouter
		routes.Export("mcpRouter", 1, false)

		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.Options(2).Auth = true
		app.Options(2).CORS = true
		app.Options(2).CredentialsCORS = true
		app.Inherit(3, 1)
		app.Middleware(3, 2)
		app.MountImport(TransportSymbol{File: "routes.ts", Name: "mcpRouter"}, 3)
		app.Export("app", 1, false)

		var index TransportIndex
		index.Options(1).BindWithSource(new("0.0.0.0"), "env_default")
		index.MountImport(TransportSymbol{File: "app.ts", Name: "app"}, 1)

		remaining := 64 << 10
		got := LinkTransports(context.Background(), []TransportModuleSummary{
			routes.ExportSummary("routes.ts", model.LangTypeScript),
			app.ExportSummary("app.ts", model.LangTypeScript),
			index.ExportSummary("index.ts", model.LangTypeScript),
		}, &remaining)
		if len(got) != 1 {
			t.Fatalf("got %d transports, want 1", len(got))
		}
		tr := got[0]
		if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || tr.BindHostSource != "env_default" ||
			!tr.AuthDetected || !tr.WildcardCORS || !tr.CredentialsCORS ||
			tr.DNSRebindingDisabledExplicit || tr.WildcardAllowedHosts {
			t.Fatalf("unexpected linked transport: %+v", tr)
		}
	})

	t.Run("factory isolation prevents sibling caller cross-bleeding", func(t *testing.T) {
		var factory TransportIndex
		factory.MarkExpressOrNode(1)
		factory.Options(1).DNS = true
		factory.Export("createApp", 1, true)

		var callerA TransportIndex
		callerA.Options(1).Bind(new("0.0.0.0"))
		callerA.Options(1).Auth = true
		callerA.InheritImport(1, TransportSymbol{File: "factory.ts", Name: "createApp"})
		callerA.MountImport(TransportSymbol{File: "factory.ts", Name: "createApp"}, 1)

		var callerB TransportIndex
		callerB.Options(1).Bind(new("127.0.0.1"))
		callerB.InheritImport(1, TransportSymbol{File: "factory.ts", Name: "createApp"})
		callerB.Declare(2, "streamable_http", model.Location{Path: "b.ts", StartLine: 10})
		callerB.Inherit(2, 1)

		remaining := 64 << 10
		got := LinkTransports(context.Background(), []TransportModuleSummary{
			factory.ExportSummary("factory.ts", model.LangTypeScript),
			callerA.ExportSummary("a.ts", model.LangTypeScript),
			callerB.ExportSummary("b.ts", model.LangTypeScript),
		}, &remaining)
		if len(got) != 1 {
			t.Fatalf("got %d transports, want 1", len(got))
		}
		tr := got[0]
		if tr.BindHost == nil || *tr.BindHost != "127.0.0.1" || tr.BindHostUnresolved || tr.AuthDetected || !tr.DNSRebindingProtected {
			t.Fatalf("factory callers cross-bled: %+v", tr)
		}
	})

	t.Run("implicit node host resolves to :: for cross-file express app", func(t *testing.T) {
		var app TransportIndex
		app.MarkExpressOrNode(1)
		app.Declare(2, "sse", model.Location{Path: "app.ts", StartLine: 4})
		app.Inherit(2, 1)
		app.Export("app", 1, false)

		var index TransportIndex
		index.Options(1).ImplicitNodeHost = true
		index.MountImport(TransportSymbol{File: "app.ts", Name: "app"}, 1)

		remaining := 64 << 10
		got := LinkTransports(context.Background(), []TransportModuleSummary{
			app.ExportSummary("app.ts", model.LangTypeScript),
			index.ExportSummary("index.ts", model.LangTypeScript),
		}, &remaining)
		if len(got) != 1 || got[0].BindHost == nil || *got[0].BindHost != "::" {
			t.Fatalf("got %+v, want ::", got)
		}
	})

	t.Run("depth cap and cycles terminate cleanly", func(t *testing.T) {
		var a, b TransportIndex
		a.Declare(1, "sse", model.Location{Path: "a.ts", StartLine: 1})
		a.InheritImport(1, TransportSymbol{File: "b.ts", Name: "b"})
		a.Export("a", 1, false)

		b.Options(1).Auth = true
		b.InheritImport(1, TransportSymbol{File: "a.ts", Name: "a"})
		b.Export("b", 1, false)

		remaining := 64 << 10
		got := LinkTransports(context.Background(), []TransportModuleSummary{
			a.ExportSummary("a.ts", model.LangTypeScript),
			b.ExportSummary("b.ts", model.LangTypeScript),
		}, &remaining)
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("cycle failed: %+v", got)
		}
	})
}

func TestLinkTransportsPropagatesDNSRebindingFlags(t *testing.T) {
	var app TransportIndex
	app.Options(1).DNSDisabled = true
	app.Options(1).WildcardAllowedHosts = true
	app.Options(1).Bind(new("127.0.0.1"))
	app.Declare(2, "streamable_http", model.Location{Path: "app.ts", StartLine: 4})
	app.Inherit(2, 1)
	app.Export("app", 1, false)

	var index TransportIndex
	index.MountImport(TransportSymbol{File: "app.ts", Name: "app"}, 1)

	remaining := 64 << 10
	got := LinkTransports(context.Background(), []TransportModuleSummary{
		app.ExportSummary("app.ts", model.LangTypeScript),
		index.ExportSummary("index.ts", model.LangTypeScript),
	}, &remaining)
	if len(got) != 1 {
		t.Fatalf("got %d transports, want 1: %+v", len(got), got)
	}
	tr := got[0]
	if !tr.DNSRebindingDisabledExplicit || !tr.WildcardAllowedHosts {
		t.Fatalf("flags not propagated: %+v", tr)
	}
}

func TestLinkTransportsPropagatesSharedInstanceFlags(t *testing.T) {
	var app TransportIndex
	app.MarkSharedServer(1)
	app.Declare(2, "streamable_http", model.Location{Path: "app.ts", StartLine: 4})
	app.Inherit(2, 1)
	app.Export("app", 1, false)

	var index TransportIndex
	index.MarkSharedTransport(1)
	index.MountImport(TransportSymbol{File: "app.ts", Name: "app"}, 1)

	remaining := 64 << 10
	got := LinkTransports(context.Background(), []TransportModuleSummary{
		app.ExportSummary("app.ts", model.LangTypeScript),
		index.ExportSummary("index.ts", model.LangTypeScript),
	}, &remaining)
	if len(got) != 1 {
		t.Fatalf("got %d transports, want 1: %+v", len(got), got)
	}
	if !got[0].SharedServerInstance || !got[0].SharedTransportInstance {
		t.Fatalf("shared flags not propagated: %+v", got[0])
	}
}

func TestOAuthStaticHelpers(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"http://auth.example.com", true},
		{"http://10.0.0.5:8080/oauth", true},
		{"http://localhost.evil.com/oauth", true},
		{"https://auth.example.com", false},
		{"http://localhost:8080/oauth", false},
		{"http://127.0.0.1:8080/oauth", false},
		{"http://127.0.0.2/oauth", false},
		{"http://[::1]:8080/oauth", false},
		{"not-a-url", false},
	} {
		if got := IsNonLoopbackHTTPURL(tc.url); got != tc.want {
			t.Errorf("IsNonLoopbackHTTPURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}

	for _, tc := range []struct {
		pat  string
		want bool
	}{
		{".*", true},
		{"^.*$", true},
		{"^https?://.*$", true},
		{"^https://.*\\.example\\.com$", false},
		{"^http://localhost:\\d+$", false},
	} {
		if got := IsPermissiveOriginRegex(tc.pat); got != tc.want {
			t.Errorf("IsPermissiveOriginRegex(%q) = %v, want %v", tc.pat, got, tc.want)
		}
	}

	if !IsWildcardRedirectURI("*") || !IsWildcardRedirectURI("https://*") || IsWildcardRedirectURI("https://app.example.com/cb") {
		t.Fatal("unexpected IsWildcardRedirectURI behavior")
	}
	if !IsOAuthDiscoveryRoute("/.well-known/oauth-protected-resource") ||
		!IsOAuthDiscoveryRoute("/.well-known/oauth-authorization-server") ||
		IsOAuthDiscoveryRoute("/health") {
		t.Fatal("unexpected IsOAuthDiscoveryRoute behavior")
	}
}
