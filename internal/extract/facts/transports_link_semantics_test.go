package facts

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

func linkFacts(t *testing.T, summaries ...TransportModuleSummary) ([]model.TransportFact, int) {
	t.Helper()
	remaining := 1 << 20
	got := LinkTransports(t.Context(), summaries, &remaining)
	return got, remaining
}

func summarySiteLoc(path string) model.Location {
	return model.Location{Path: path, StartLine: 3, EndLine: 3, StartColumn: 1, EndColumn: 10}
}

func TestLinkTransportsAuthPredicateResolution(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	gate := TransportModuleSummary{
		Path: "gate.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{ID: 1}, {ID: 2}, {ID: 3}},
		Exports: map[string]TransportExportEdge{
			"sync":  {Name: "sync", LocalID: 1, AuthPredicate: true},
			"async": {Name: "async", LocalID: 2, AuthPredicate: true, AuthPredicateAsync: true},
			"plain": {Name: "plain", LocalID: 3},
		},
	}
	serverWith := func(refs ...TransportPredicateRef) TransportModuleSummary {
		return TransportModuleSummary{
			Path: "server.ts", Lang: model.LangTypeScript,
			Scopes: []TransportScopeSummary{
				{ID: 1, AuthPredicates: refs},
				{ID: 2, Parents: []uint32{1}},
			},
			Sites: []TransportSiteSummary{{ScopeID: 2, Kind: "streamable_http", Loc: loc}},
		}
	}
	syncRef := TransportPredicateRef{Target: TransportSymbol{File: "gate.ts", Name: "sync"}}
	asyncRef := TransportPredicateRef{Target: TransportSymbol{File: "gate.ts", Name: "async"}}
	plainRef := TransportPredicateRef{Target: TransportSymbol{File: "gate.ts", Name: "plain"}}

	for _, tc := range []struct {
		name string
		refs []TransportPredicateRef
		want bool
	}{
		{"sync unawaited predicate authenticates", []TransportPredicateRef{syncRef}, true},
		{"awaited async predicate authenticates", []TransportPredicateRef{{Target: asyncRef.Target, Awaited: true}}, true},
		{"unawaited async predicate does not authenticate", []TransportPredicateRef{asyncRef}, false},
		{"plain export does not authenticate", []TransportPredicateRef{plainRef}, false},
		{"unresolved predicate does not authenticate", []TransportPredicateRef{{Target: TransportSymbol{File: "missing.ts", Name: "sync"}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := linkFacts(t, gate, serverWith(tc.refs...))
			if len(got) != 1 || got[0].AuthDetected != tc.want {
				t.Fatalf("AuthDetected = %+v, want %v", got, tc.want)
			}
		})
	}
}

func TestLinkTransportsLocalhostGuardProofs(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	directLoc := model.Location{Path: "a.ts", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 2}
	scopes := make([]TransportScopeSummary, 7)
	scopes[0] = TransportScopeSummary{ID: 1}
	scopes[1] = TransportScopeSummary{ID: 2, Options: TransportOptions{DNS: true, ExplicitHostOrigin: true}}
	scopes[2] = TransportScopeSummary{ID: 3, Options: TransportOptions{DNS: true}}
	scopes[3] = TransportScopeSummary{ID: 4, LocalhostGuards: []TransportSymbol{{File: "guards.ts", Name: "direct"}}}
	scopes[4] = TransportScopeSummary{ID: 5, LocalhostGuardCalls: []TransportSymbol{{File: "guards.ts", Name: "factory"}}}
	scopes[5] = TransportScopeSummary{ID: 6, LocalhostGuards: []TransportSymbol{{File: "guards.ts", Name: "missing"}}}
	scopes[6] = TransportScopeSummary{ID: 7}
	guards := TransportModuleSummary{
		Path: "guards.ts", Lang: model.LangTypeScript,
		Scopes: scopes,
		Exports: map[string]TransportExportEdge{
			"direct":  {Name: "direct", LocalID: 1, LocalhostGuard: true},
			"factory": {Name: "factory", LocalID: 2, IsFactory: true},
			"half":    {Name: "half", LocalID: 3},
			"wrap":    {Name: "wrap", LocalID: 4},
			"wrapFac": {Name: "wrapFac", LocalID: 5, IsFactory: true},
			"orphan":  {Name: "orphan", LocalID: 99},
			"plain":   {Name: "plain", LocalID: 7},
		},
	}
	serverWith := func(guards []TransportSymbol, calls []TransportSymbol) TransportModuleSummary {
		return TransportModuleSummary{
			Path: "server.ts", Lang: model.LangTypeScript,
			Scopes: []TransportScopeSummary{{ID: 1, LocalhostGuards: guards, LocalhostGuardCalls: calls}},
			Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
		}
	}
	sym := func(name string) TransportSymbol { return TransportSymbol{File: "guards.ts", Name: name} }
	_ = directLoc

	for _, tc := range []struct {
		name     string
		guards   []TransportSymbol
		calls    []TransportSymbol
		wantBoth bool
	}{
		{"direct guard import", []TransportSymbol{sym("direct")}, nil, true},
		{"factory call proof", nil, []TransportSymbol{sym("factory")}, true},
		{"factory via import does not prove", []TransportSymbol{sym("factory")}, nil, false},
		{"non-factory via call does not prove", nil, []TransportSymbol{sym("direct")}, false},
		{"recursive localhost guard import", []TransportSymbol{sym("wrap")}, nil, true},
		{"recursive localhost guard call", nil, []TransportSymbol{sym("wrapFac")}, true},
		{"half proof requires explicit host origin", []TransportSymbol{sym("half")}, nil, false},
		{"missing guard scope fails closed", []TransportSymbol{sym("orphan")}, nil, false},
		{"unresolved guard symbol fails closed", []TransportSymbol{{File: "guards.ts", Name: "absent"}}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := linkFacts(t, guards, serverWith(tc.guards, tc.calls))
			if len(got) != 1 {
				t.Fatalf("got %d facts, want 1: %+v", len(got), got)
			}
			if got[0].ExplicitHostOrigin != tc.wantBoth || got[0].DNSRebindingProtected != tc.wantBoth {
				t.Fatalf("DNS=%v Explicit=%v, want %v: %+v", got[0].DNSRebindingProtected, got[0].ExplicitHostOrigin, tc.wantBoth, got[0])
			}
		})
	}
}

func TestLinkTransportsLocalhostGuardDepthLimit(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	// Build a chain of non-factory wrappers ending in a direct proof, and a
	// chain of factory calls ending in a proven scope.
	buildGuardChain := func(wrappers int, factory bool) (TransportModuleSummary, []TransportSymbol, []TransportSymbol) {
		var scopes []TransportScopeSummary
		exports := make(map[string]TransportExportEdge)
		directName := "direct"
		lastName := directName
		var nextID uint32
		for i := wrappers; i >= 1; i-- {
			name := fmt.Sprintf("wrap%d", i)
			nextID++
			id := nextID
			sc := TransportScopeSummary{ID: id}
			if factory {
				sc.LocalhostGuardCalls = []TransportSymbol{{File: "chain.ts", Name: lastName}}
				exports[name] = TransportExportEdge{Name: name, LocalID: id, IsFactory: true}
			} else {
				sc.LocalhostGuards = []TransportSymbol{{File: "chain.ts", Name: lastName}}
				exports[name] = TransportExportEdge{Name: name, LocalID: id}
			}
			scopes = append(scopes, sc)
			lastName = name
		}
		directID := nextID + 1
		if factory {
			scopes = append(scopes, TransportScopeSummary{ID: directID, Options: TransportOptions{DNS: true, ExplicitHostOrigin: true}})
			exports[directName] = TransportExportEdge{Name: directName, LocalID: directID, IsFactory: true}
		} else {
			scopes = append(scopes, TransportScopeSummary{ID: directID})
			exports[directName] = TransportExportEdge{Name: directName, LocalID: directID, LocalhostGuard: true}
		}
		mod := TransportModuleSummary{Path: "chain.ts", Lang: model.LangTypeScript, Scopes: scopes, Exports: exports}
		entry := TransportSymbol{File: "chain.ts", Name: lastName}
		if factory {
			return mod, nil, []TransportSymbol{entry}
		}
		return mod, []TransportSymbol{entry}, nil
	}

	for _, tc := range []struct {
		name     string
		wrappers int
		factory  bool
		want     bool
	}{
		{"non-factory proof at depth four", 3, false, true},
		{"non-factory proof beyond depth four", 4, false, false},
		{"non-factory deep chain stays bounded", 6, false, false},
		{"factory proof at depth four", 3, true, true},
		{"factory proof beyond depth four", 4, true, false},
		{"factory deep chain stays bounded", 6, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, guardSymbols, callSymbols := buildGuardChain(tc.wrappers, tc.factory)
			server := TransportModuleSummary{
				Path: "server.ts", Lang: model.LangTypeScript,
				Scopes: []TransportScopeSummary{{ID: 1, LocalhostGuards: guardSymbols, LocalhostGuardCalls: callSymbols}},
				Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
			}
			got, _ := linkFacts(t, chain, server)
			if len(got) != 1 || got[0].DNSRebindingProtected != tc.want || got[0].ExplicitHostOrigin != tc.want {
				t.Fatalf("got %+v, want DNS/Explicit=%v", got, tc.want)
			}
		})
	}
}

func TestLinkTransportsLocalhostGuardBudgetBoundary(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	guards := TransportModuleSummary{
		Path: "guards.ts", Lang: model.LangTypeScript,
		Scopes:  []TransportScopeSummary{{ID: 1}},
		Exports: map[string]TransportExportEdge{"direct": {Name: "direct", LocalID: 1, LocalhostGuard: true}},
	}
	server := TransportModuleSummary{
		Path: "server.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{ID: 1, LocalhostGuards: []TransportSymbol{{File: "guards.ts", Name: "direct"}}}},
		Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
	}
	id := model.TransportIDForLanguage(model.LangTypeScript, loc.Path, "streamable_http", 1)
	// Site charge plus node charge (1 + len(LocalhostGuards)) leaves exactly
	// zero before the guard proof check.
	remaining := 192 + len(id) + 2
	got := LinkTransports(t.Context(), []TransportModuleSummary{guards, server}, &remaining)
	if len(got) != 1 || !got[0].DNSRebindingProtected || !got[0].ExplicitHostOrigin {
		t.Fatalf("zero-budget guard proof = %+v (remaining=%d)", got, remaining)
	}
	if remaining != -16 {
		t.Fatalf("guard proof budget accounting = %d, want -16", remaining)
	}
}

func TestLinkTransportsWrapperForwardingRequiresProvenExport(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	wrapper := TransportModuleSummary{
		Path: "wrap.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{ID: 1, Options: TransportOptions{Auth: true}}, {ID: 2}},
		Exports: map[string]TransportExportEdge{
			"proven": {Name: "proven", LocalID: 1, IsWrapper: true},
			"plain":  {Name: "plain", LocalID: 2},
		},
	}
	for _, tc := range []struct {
		name     string
		target   string
		wantAuth bool
	}{
		{"proven wrapper forwards mount", "proven", true},
		{"unproven export does not forward", "plain", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := TransportModuleSummary{
				Path: "server.ts", Lang: model.LangTypeScript,
				Scopes: []TransportScopeSummary{{ID: 1}, {ID: 2, Options: TransportOptions{Auth: true}}},
				Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
				Wrappers: []TransportWrapperEdge{{
					Target: TransportSymbol{File: "wrap.ts", Name: tc.target},
					AppID:  1, CallID: 2,
				}},
			}
			got, _ := linkFacts(t, wrapper, server)
			if len(got) != 1 || got[0].AuthDetected != tc.wantAuth {
				t.Fatalf("AuthDetected = %+v, want %v", got, tc.wantAuth)
			}
		})
	}
}

func TestLinkTransportsMountDepthAndBranchSelection(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	makeMountChain := func(n int, terminalAuth bool) []TransportModuleSummary {
		modules := make([]TransportModuleSummary, n)
		for i := range modules {
			path := fmt.Sprintf("m%d.ts", i)
			mod := TransportModuleSummary{
				Path: path, Lang: model.LangTypeScript,
				Scopes:  []TransportScopeSummary{{ID: 1}},
				Exports: map[string]TransportExportEdge{"app": {Name: "app", LocalID: 1}},
			}
			if i > 0 {
				mod.Mounts = []TransportMountEdge{{
					Target:   TransportSymbol{File: fmt.Sprintf("m%d.ts", i-1), Name: "app"},
					ParentID: 1,
				}}
			}
			if i == n-1 && terminalAuth {
				mod.Scopes[0].Options.Auth = true
			}
			modules[i] = mod
		}
		modules[0].Sites = []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}}
		return modules
	}

	t.Run("cross-file mount chain includes depth four", func(t *testing.T) {
		got, _ := linkFacts(t, makeMountChain(5, true)...)
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("depth-four mount chain = %+v", got)
		}
	})
	t.Run("cross-file mount chain stops beyond depth four", func(t *testing.T) {
		got, _ := linkFacts(t, makeMountChain(6, true)...)
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("over-depth mount chain = %+v", got)
		}
	})

	t.Run("depth-cap same-file parent survives while cross-file parent drops", func(t *testing.T) {
		modules := makeMountChain(5, false)
		// At depth four, m4 keeps its same-file mount parent (auth) while the
		// cross-file parent m5 is ignored.
		modules[4].Scopes[0].MountParents = []uint32{2}
		modules[4].Scopes = append(modules[4].Scopes, TransportScopeSummary{ID: 2, Options: TransportOptions{Auth: true}})
		extra := TransportModuleSummary{
			Path: "m5.ts", Lang: model.LangTypeScript,
			Scopes:  []TransportScopeSummary{{ID: 1}},
			Exports: map[string]TransportExportEdge{"app": {Name: "app", LocalID: 1}},
			Mounts:  []TransportMountEdge{{Target: TransportSymbol{File: "m4.ts", Name: "app"}, ParentID: 1}},
		}
		got, _ := linkFacts(t, append(modules, extra)...)
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("same-file depth-cap parent = %+v", got)
		}
	})

	t.Run("multiple mount parents branch deterministically by chosen parent", func(t *testing.T) {
		var idx TransportIndex
		idx.Options(1)
		idx.Options(2).Auth = true
		idx.Options(3)
		idx.Mount(1, 2)
		idx.Mount(1, 3)
		idx.Declare(1, "streamable_http", loc)
		got, _ := linkFacts(t, idx.ExportSummary("server.ts", model.LangTypeScript))
		if len(got) != 2 {
			t.Fatalf("branch count = %d: %+v", len(got), got)
		}
		if !got[0].AuthDetected || got[1].AuthDetected {
			t.Fatalf("branch parents not isolated: %+v", got)
		}
	})
}

func TestLinkTransportsDepthLimitedMiddlewareAndPredicates(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	gate := TransportModuleSummary{
		Path: "gate.ts", Lang: model.LangTypeScript,
		Scopes:  []TransportScopeSummary{{ID: 1}},
		Exports: map[string]TransportExportEdge{"sync": {Name: "sync", LocalID: 1, AuthPredicate: true}},
	}
	predSym := TransportPredicateRef{Target: TransportSymbol{File: "gate.ts", Name: "sync"}}

	// Build an inheritance chain of cross-file ParentImports starting at h0
	// and ending in a scope with an auth predicate; depth increments per hop.
	predicateChain := func(hops int) []TransportModuleSummary {
		mods := make([]TransportModuleSummary, hops+1)
		for i := range mods {
			path := fmt.Sprintf("h%d.ts", i)
			sc := TransportScopeSummary{ID: 1}
			if i == hops {
				sc.AuthPredicates = []TransportPredicateRef{predSym}
			}
			mods[i] = TransportModuleSummary{
				Path: path, Lang: model.LangTypeScript,
				Scopes:  []TransportScopeSummary{sc},
				Exports: map[string]TransportExportEdge{"entry": {Name: "entry", LocalID: 1}},
			}
			if i < hops {
				mods[i].Scopes[0].ParentImports = []TransportSymbol{{File: fmt.Sprintf("h%d.ts", i+1), Name: "entry"}}
			}
		}
		mods[0].Sites = []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}}
		return mods
	}
	t.Run("auth predicate applies below depth cap", func(t *testing.T) {
		// hops=3 means terminal predicate scope is reached at depth three.
		got, _ := linkFacts(t, append(predicateChain(3), gate)...)
		if len(got) != 1 || !got[0].AuthDetected {
			t.Fatalf("depth-three predicate = %+v", got)
		}
	})
	t.Run("auth predicate ignored at depth cap", func(t *testing.T) {
		// hops=4 means terminal predicate scope is reached at depth four.
		got, _ := linkFacts(t, append(predicateChain(4), gate)...)
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("depth-four predicate = %+v", got)
		}
	})
	t.Run("parent import traversal stops beyond depth cap", func(t *testing.T) {
		// Put Auth on the scope one hop beyond the depth-four limit; it must not
		// be reached even though it is a real export.
		mods := predicateChain(4)
		mods[4].Scopes[0].AuthPredicates = nil
		mods[4].Scopes[0].ParentImports = []TransportSymbol{{File: "h5.ts", Name: "entry"}}
		final := TransportModuleSummary{
			Path: "h5.ts", Lang: model.LangTypeScript,
			Scopes:  []TransportScopeSummary{{ID: 1, Options: TransportOptions{Auth: true}}},
			Exports: map[string]TransportExportEdge{"entry": {Name: "entry", LocalID: 1}},
		}
		got, _ := linkFacts(t, append(mods, final)...)
		if len(got) != 1 || got[0].AuthDetected {
			t.Fatalf("depth-beyond-five parent import = %+v", got)
		}
	})
}

func TestLinkTransportsHostLoopbackAndMountedSemantics(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	hostA, hostB := "127.0.0.1", "0.0.0.0"

	linkScope := func(t *testing.T, scopes []TransportScopeSummary) model.TransportFact {
		t.Helper()
		var siteID uint32
		for range scopes {
			siteID++
		}
		mod := TransportModuleSummary{
			Path: "server.ts", Lang: model.LangTypeScript,
			Scopes: scopes,
			Sites:  []TransportSiteSummary{{ScopeID: siteID, Kind: "streamable_http", Loc: loc}},
		}
		got, _ := linkFacts(t, mod)
		if len(got) != 1 {
			t.Fatalf("got %d facts, want 1: %+v", len(got), got)
		}
		return got[0]
	}

	t.Run("conflicting inherited hosts stay unresolved", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{Host: &hostB}},
			{ID: 2, Options: TransportOptions{Host: &hostA}},
			{ID: 3, Parents: []uint32{1, 2}},
		})
		if !fact.BindHostUnresolved || fact.BindHost != nil {
			t.Fatalf("conflicting hosts = %+v", fact)
		}
	})
	t.Run("same inherited host preserves first source", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{Host: &hostA, HostSource: "literal"}},
			{ID: 2, Options: TransportOptions{Host: &hostA, HostSource: "env_default"}, Parents: []uint32{1}},
			{ID: 3, Parents: []uint32{2}},
		})
		if fact.BindHost == nil || *fact.BindHost != hostA || fact.BindHostSource != "env_default" {
			t.Fatalf("host provenance = %+v", fact)
		}
	})
	t.Run("empty inherited source clears stale source", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{Host: &hostA, HostSource: ""}},
			{ID: 2, Options: TransportOptions{Host: &hostA, HostSource: "env_default"}, Parents: []uint32{1}},
			{ID: 3, Parents: []uint32{2}},
		})
		if fact.BindHostSource != "" {
			t.Fatalf("host provenance = %+v", fact)
		}
	})
	t.Run("default loopback is remembered across scopes", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{DefaultLoopback: true}},
			{ID: 2, Parents: []uint32{1}},
		})
		if fact.BindHostUnresolved {
			t.Fatalf("default loopback should resolve bind: %+v", fact)
		}
	})
	t.Run("unknown host merges with explicit host and stays unresolved", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{UnknownHost: true, Host: &hostA}},
			{ID: 2, Parents: []uint32{1}},
		})
		if !fact.BindHostUnresolved || fact.BindHost != nil {
			t.Fatalf("unknown host merge = %+v", fact)
		}
	})
	t.Run("no host and no default loopback stays unresolved", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{{ID: 1}})
		if !fact.BindHostUnresolved {
			t.Fatalf("missing host should be unresolved: %+v", fact)
		}
	})
	t.Run("direct host override ignores inherited parent host", func(t *testing.T) {
		fact := linkScope(t, []TransportScopeSummary{
			{ID: 1, Options: TransportOptions{Host: &hostB}},
			{ID: 2, Options: TransportOptions{Host: &hostA}, Parents: []uint32{1}},
		})
		if fact.BindHost == nil || *fact.BindHost != hostA || fact.BindHostUnresolved {
			t.Fatalf("direct host override = %+v", fact)
		}
	})

	mountedCases := []struct {
		name   string
		mutate func(*TransportOptions)
	}{
		{"none", func(*TransportOptions) {}},
		{"route mount", func(*TransportOptions) {}},
		{"default loopback", func(o *TransportOptions) { o.DefaultLoopback = true }},
		{"explicit host", func(o *TransportOptions) { o.Host = &hostA }},
		{"unknown host", func(o *TransportOptions) { o.UnknownHost = true }},
		{"implicit node host", func(o *TransportOptions) { o.ImplicitNodeHost = true }},
	}
	for _, tc := range mountedCases {
		t.Run("unmounted helper "+tc.name, func(t *testing.T) {
			var idx TransportIndex
			idx.Options(1).HelperOnly = true
			tc.mutate(idx.Options(1))
			if tc.name == "route mount" {
				idx.MarkRouteMount(1)
			}
			idx.Declare(1, "streamable_http", loc)
			got, _ := linkFacts(t, idx.ExportSummary("server.ts", model.LangTypeScript))
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			wantUnmounted := tc.name == "none"
			if got[0].UnmountedHelper != wantUnmounted {
				t.Fatalf("%s: UnmountedHelper=%v, want %v", tc.name, got[0].UnmountedHelper, wantUnmounted)
			}
		})
	}
}

func TestLinkTransportsHostBudgetBoundary(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	host := "127.0.0.1"
	var idx TransportIndex
	idx.Options(1).Bind(&host)
	idx.Declare(1, "sse", loc)
	summary := idx.ExportSummary("server.ts", model.LangTypeScript)
	id := model.TransportIDForLanguage(model.LangTypeScript, loc.Path, "sse", 1)
	// Site charge + node charge + bind host charge.
	exact := 192 + len(id) + 1 + len(host)

	tooSmall := exact - 1
	if got := LinkTransports(t.Context(), []TransportModuleSummary{summary}, &tooSmall); got != nil {
		t.Fatalf("under-budget bind returned %+v (remaining=%d)", got, tooSmall)
	}
	exactRemaining := exact
	got := LinkTransports(t.Context(), []TransportModuleSummary{summary}, &exactRemaining)
	if len(got) != 1 || got[0].BindHost == nil || *got[0].BindHost != host || exactRemaining != 0 {
		t.Fatalf("exact-budget bind = %+v remaining=%d", got, exactRemaining)
	}
}

type sequenceContext struct {
	calls  atomic.Int32
	failAt int32
}

func (c *sequenceContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *sequenceContext) Done() <-chan struct{}       { return nil }
func (c *sequenceContext) Err() error {
	if c.calls.Add(1) >= c.failAt {
		return context.Canceled
	}
	return nil
}
func (c *sequenceContext) Value(any) any { return nil }

func TestLinkTransportsContextCancellationStopsWork(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	host := "127.0.0.1"
	plain := TransportModuleSummary{
		Path: "server.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{ID: 1}},
		Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
	}
	canceledRemaining := 1 << 20
	if got := LinkTransports(context.Background(), []TransportModuleSummary{plain}, &canceledRemaining); len(got) != 1 {
		t.Fatalf("baseline = %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	remaining := 1 << 20
	if got := LinkTransports(ctx, []TransportModuleSummary{plain}, &remaining); got != nil {
		t.Fatalf("canceled context produced %+v", got)
	}

	// Cancel after the site check but before the node visit check.
	nodeCtx := &sequenceContext{failAt: 2}
	remaining = 1 << 20
	if got := LinkTransports(nodeCtx, []TransportModuleSummary{plain}, &remaining); got != nil {
		t.Fatalf("node-canceled context produced %+v", got)
	}

	// Cancel after the node check but before the bind-host check.
	hostScope := TransportModuleSummary{
		Path: "server.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{ID: 1, Options: TransportOptions{Host: &host}}},
		Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
	}
	hostCtx := &sequenceContext{failAt: 3}
	remaining = 1 << 20
	if got := LinkTransports(hostCtx, []TransportModuleSummary{hostScope}, &remaining); got != nil {
		t.Fatalf("host-canceled context produced %+v", got)
	}
}

func TestLinkTransportsFrameworkDNSAndAuthOnlyTable(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	loopback := "127.0.0.1"
	remote := "192.168.1.5"

	type dnsCase struct {
		name    string
		opts    TransportOptions
		kind    string
		wantDNS bool
	}
	for _, tc := range []dnsCase{
		{"framework default loopback protects", TransportOptions{FrameworkDefaultDNS: true, Host: &loopback}, "streamable_http", true},
		{"framework default requires streamable kind", TransportOptions{FrameworkDefaultDNS: true, Host: &loopback}, "sse", false},
		{"framework default disabled explicitly", TransportOptions{FrameworkDefaultDNS: true, DNSDisabled: true, Host: &loopback}, "streamable_http", false},
		{"framework default conflicts with unknown host", TransportOptions{FrameworkDefaultDNS: true, UnknownHost: true, Host: &loopback, HostSource: ""}, "streamable_http", false},
		{"framework default requires empty host source", TransportOptions{FrameworkDefaultDNS: true, Host: &loopback, HostSource: "env_default"}, "streamable_http", false},
		{"framework default requires loopback host", TransportOptions{FrameworkDefaultDNS: true, Host: &remote}, "streamable_http", false},
		{"framework default disabled signal", TransportOptions{FrameworkDefaultDNS: false, Host: &loopback}, "streamable_http", false},
		{"framework default nil host with default loopback", TransportOptions{FrameworkDefaultDNS: true, DefaultLoopback: true}, "streamable_http", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mod := TransportModuleSummary{
				Path: "server.ts", Lang: model.LangTypeScript,
				Scopes: []TransportScopeSummary{{ID: 1, Options: tc.opts}},
				Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: tc.kind, Loc: loc}},
			}
			got, _ := linkFacts(t, mod)
			if len(got) != 1 || got[0].DNSRebindingProtected != tc.wantDNS {
				t.Fatalf("DNSRebindingProtected = %+v, want %v", got, tc.wantDNS)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		opts     TransportOptions
		kind     string
		wantAuth bool
	}{
		{"streamable-only auth applies to streamable", TransportOptions{AuthStreamableHTTPOnly: true}, "streamable_http", true},
		{"streamable-only auth does not apply to sse", TransportOptions{AuthStreamableHTTPOnly: true}, "sse", false},
		{"streamable-only auth suppressed by custom path", TransportOptions{AuthStreamableHTTPOnly: true, CustomStreamableHTTPPath: true}, "streamable_http", false},
		{"explicit auth always applies", TransportOptions{Auth: true}, "sse", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mod := TransportModuleSummary{
				Path: "server.ts", Lang: model.LangTypeScript,
				Scopes: []TransportScopeSummary{{ID: 1, Options: tc.opts}},
				Sites:  []TransportSiteSummary{{ScopeID: 1, Kind: tc.kind, Loc: loc}},
			}
			got, _ := linkFacts(t, mod)
			if len(got) != 1 || got[0].AuthDetected != tc.wantAuth {
				t.Fatalf("AuthDetected = %+v, want %v", got, tc.wantAuth)
			}
		})
	}
}

func TestLinkTransportsReExportDepthAndCycle(t *testing.T) {
	loc := summarySiteLoc("server.ts")
	gate := TransportModuleSummary{
		Path: "gate.ts", Lang: model.LangTypeScript,
		Scopes:  []TransportScopeSummary{{ID: 1, Options: TransportOptions{Auth: true}}},
		Exports: map[string]TransportExportEdge{"target": {Name: "target", LocalID: 1}},
	}
	server := TransportModuleSummary{
		Path: "server.ts", Lang: model.LangTypeScript,
		Scopes: []TransportScopeSummary{{
			ID:            1,
			ParentImports: []TransportSymbol{{File: "alias.ts", Name: "a"}},
		}},
		Sites: []TransportSiteSummary{{ScopeID: 1, Kind: "streamable_http", Loc: loc}},
	}
	alias := TransportModuleSummary{
		Path: "alias.ts", Lang: model.LangTypeScript,
		Exports: map[string]TransportExportEdge{
			"a": {Name: "a", ReExport: TransportSymbol{File: "alias.ts", Name: "b"}},
			"b": {Name: "b", ReExport: TransportSymbol{File: "alias.ts", Name: "c"}},
			"c": {Name: "c", ReExport: TransportSymbol{File: "alias.ts", Name: "d"}},
			"d": {Name: "d", ReExport: TransportSymbol{File: "gate.ts", Name: "target"}},
		},
	}
	got, _ := linkFacts(t, alias, gate, server)
	if len(got) != 1 || !got[0].AuthDetected {
		t.Fatalf("four-hop re-export chain = %+v", got)
	}

	cyclic := TransportModuleSummary{
		Path: "alias.ts", Lang: model.LangTypeScript,
		Exports: map[string]TransportExportEdge{
			"a": {Name: "a", ReExport: TransportSymbol{File: "alias.ts", Name: "b"}},
			"b": {Name: "b", ReExport: TransportSymbol{File: "alias.ts", Name: "a"}},
		},
	}
	got, _ = linkFacts(t, cyclic, gate, server)
	if len(got) != 1 || got[0].AuthDetected {
		t.Fatalf("cyclic re-export resolved: %+v", got)
	}
}
