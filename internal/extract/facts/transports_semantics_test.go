package facts

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestTransportOptionsBindSourceProvenance(t *testing.T) {
	var opts TransportOptions
	hostA, hostB := "127.0.0.1", "0.0.0.0"

	opts.BindWithSource(&hostA, "env_default")
	if opts.Host != &hostA || opts.HostSource != "env_default" || opts.UnknownHost {
		t.Fatalf("initial bind = %+v", opts)
	}

	// Re-binding the same host with a non-empty source keeps the first provenance.
	opts.BindWithSource(&hostA, "literal")
	if opts.HostSource != "env_default" || opts.UnknownHost {
		t.Fatalf("same-host rebind changed provenance: %+v", opts)
	}

	// An empty source clears stale provenance on the same host.
	opts.BindWithSource(&hostA, "")
	if opts.HostSource != "" || opts.UnknownHost {
		t.Fatalf("same-host empty source = %+v", opts)
	}

	// A conflicting host makes the bind unresolved while recording the latest host.
	opts.BindWithSource(&hostB, "env_default")
	if !opts.UnknownHost || opts.Host != &hostB || opts.HostSource != "env_default" {
		t.Fatalf("conflicting host bind = %+v", opts)
	}

	opts.BindWithSource(nil, "env_default")
	if !opts.UnknownHost || opts.Host != nil || opts.HostSource != "" {
		t.Fatalf("nil host bind = %+v", opts)
	}
}

func TestTransportOptionsGuardsAndExposureMerge(t *testing.T) {
	boolFields := []struct {
		name string
		get  func(*TransportOptions) *bool
	}{
		{"Auth", func(o *TransportOptions) *bool { return &o.Auth }},
		{"AuthStreamableHTTPOnly", func(o *TransportOptions) *bool { return &o.AuthStreamableHTTPOnly }},
		{"CustomStreamableHTTPPath", func(o *TransportOptions) *bool { return &o.CustomStreamableHTTPPath }},
		{"DNS", func(o *TransportOptions) *bool { return &o.DNS }},
		{"CORS", func(o *TransportOptions) *bool { return &o.CORS }},
		{"ReflectedCORS", func(o *TransportOptions) *bool { return &o.ReflectedCORS }},
		{"FrameworkDefaultDNS", func(o *TransportOptions) *bool { return &o.FrameworkDefaultDNS }},
		{"DNSDisabled", func(o *TransportOptions) *bool { return &o.DNSDisabled }},
		{"ExplicitHostOrigin", func(o *TransportOptions) *bool { return &o.ExplicitHostOrigin }},
		{"WildcardAllowedHosts", func(o *TransportOptions) *bool { return &o.WildcardAllowedHosts }},
		{"SharedServerInstance", func(o *TransportOptions) *bool { return &o.SharedServerInstance }},
		{"SharedTransportInstance", func(o *TransportOptions) *bool { return &o.SharedTransportInstance }},
		{"WeakSessionIDGenerator", func(o *TransportOptions) *bool { return &o.WeakSessionIDGenerator }},
	}
	for _, tc := range boolFields {
		var got, other TransportOptions
		*tc.get(&other) = true
		got.guards(other)
		if !*tc.get(&got) {
			t.Errorf("guards did not merge %s=true", tc.name)
		}
	}

	// Credentials merge only when the source exposure is permissive itself.
	for _, tc := range []struct {
		name  string
		other TransportOptions
		want  bool
	}{
		{"credentials without permissive origin", TransportOptions{CredentialsCORS: true}, false},
		{"credentials with wildcard origin", TransportOptions{CredentialsCORS: true, CORS: true}, true},
		{"credentials with reflected origin", TransportOptions{CredentialsCORS: true, ReflectedCORS: true}, true},
		{"plain wildcard origin", TransportOptions{CORS: true}, false},
	} {
		var got TransportOptions
		got.guards(tc.other)
		if got.CredentialsCORS != tc.want {
			t.Errorf("%s: CredentialsCORS=%v, want %v", tc.name, got.CredentialsCORS, tc.want)
		}
	}
	var existing TransportOptions
	existing.CredentialsCORS = true
	existing.exposure(TransportOptions{})
	if !existing.CredentialsCORS {
		t.Fatal("existing credentials flag was cleared")
	}
}

func TestTransportIndexNewScopeAndHasScope(t *testing.T) {
	var idx TransportIndex
	first := idx.NewScope()
	second := idx.NewScope()
	if first == 0 || second == 0 || first == second {
		t.Fatalf("NewScope returned invalid ids: %d, %d", first, second)
	}
	if !idx.HasScope(first) || !idx.HasScope(second) {
		t.Fatal("NewScope did not register created scopes")
	}
	if idx.HasScope(0) || idx.HasScope(123456) {
		t.Fatal("HasScope accepted zero or unknown id")
	}
	if idx.Options(first).Host != nil {
		t.Fatal("unexpected options on new scope")
	}
}

func TestTransportIndexRouteMountAndWildcardHosts(t *testing.T) {
	var idx TransportIndex
	idx.MarkRouteMount(0)
	if idx.HasScope(0) {
		t.Fatal("MarkRouteMount(0) created a scope")
	}
	idx.MarkRouteMount(7)
	idx.Declare(0, "stdio", model.Location{Path: "a.ts", StartLine: 1})
	idx.Declare(7, "sse", model.Location{Path: "a.ts", StartLine: 2})
	idx.MarkWildcardAllowedHosts()
	summary := idx.ExportSummary("a.ts", model.LangTypeScript)
	if len(summary.Scopes) != 1 || !summary.Scopes[0].RouteMount || !summary.Scopes[0].Options.WildcardAllowedHosts {
		t.Fatalf("scope summary = %+v", summary.Scopes)
	}
	if idx.HasScope(0) {
		t.Fatal("wildcard marking created scope 0")
	}
	if len(summary.Sites) != 2 || summary.Sites[0].ScopeID != 0 || summary.Sites[1].ScopeID != 1 {
		t.Fatalf("site summaries = %+v", summary.Sites)
	}
}

func TestTransportIndexSymbolImportValidation(t *testing.T) {
	type method struct {
		name string
		run  func(*TransportIndex, uintptr, TransportSymbol)
		get  func(TransportScopeSummary) int
	}
	methods := []method{
		{"auth_predicate", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.AuthPredicateImport(id, sym, true) }, func(sc TransportScopeSummary) int { return len(sc.AuthPredicates) }},
		{"localhost_guard", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.LocalhostGuardImport(id, sym) }, func(sc TransportScopeSummary) int { return len(sc.LocalhostGuards) }},
		{"localhost_guard_call", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.LocalhostGuardCall(id, sym) }, func(sc TransportScopeSummary) int { return len(sc.LocalhostGuardCalls) }},
		{"inherit_import", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.InheritImport(id, sym) }, func(sc TransportScopeSummary) int { return len(sc.ParentImports) }},
		{"middleware_import", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.MiddlewareImport(id, sym) }, func(sc TransportScopeSummary) int { return len(sc.MiddlewareImports) }},
		{"middleware_call", func(idx *TransportIndex, id uintptr, sym TransportSymbol) { idx.MiddlewareCall(id, sym) }, func(sc TransportScopeSummary) int { return len(sc.MiddlewareCalls) }},
	}
	validSym := TransportSymbol{File: "guards.ts", Name: "guard"}
	invalid := []struct {
		name string
		id   uintptr
		sym  TransportSymbol
	}{
		{"zero id", 0, validSym},
		{"empty file", 1, TransportSymbol{File: "", Name: "guard"}},
		{"empty name", 1, TransportSymbol{File: "guards.ts", Name: ""}},
	}
	for _, m := range methods {
		t.Run(m.name, func(t *testing.T) {
			for _, tc := range invalid {
				var idx TransportIndex
				m.run(&idx, tc.id, tc.sym)
				summary := idx.ExportSummary("x.ts", model.LangTypeScript)
				if len(summary.Scopes) != 0 {
					t.Fatalf("%s: invalid import recorded scope %+v", tc.name, summary.Scopes)
				}
			}
			var idx TransportIndex
			m.run(&idx, 1, validSym)
			summary := idx.ExportSummary("x.ts", model.LangTypeScript)
			if len(summary.Scopes) != 1 || m.get(summary.Scopes[0]) != 1 {
				t.Fatalf("valid import not recorded: %+v", summary.Scopes)
			}
			if m.name == "auth_predicate" {
				got := summary.Scopes[0].AuthPredicates[0]
				if got.Target != validSym || !got.Awaited {
					t.Fatalf("predicate metadata = %+v", got)
				}
			}
		})
	}
}

func TestTransportIndexRelationValidationAndSummary(t *testing.T) {
	type relation struct {
		name     string
		run      func(*TransportIndex, uintptr, uintptr)
		field    func(TransportScopeSummary) []uint32
		wantList []uint32
	}
	relations := []relation{
		{"inherit", func(idx *TransportIndex, id, parent uintptr) { idx.Inherit(id, parent) }, func(sc TransportScopeSummary) []uint32 { return sc.Parents }, []uint32{2}},
		{"exposure", func(idx *TransportIndex, id, parent uintptr) { idx.InheritExposureOnly(id, parent) }, func(sc TransportScopeSummary) []uint32 { return sc.ExposureParents }, []uint32{2}},
		{"middleware", func(idx *TransportIndex, id, handler uintptr) { idx.Middleware(id, handler) }, func(sc TransportScopeSummary) []uint32 { return sc.Middleware }, []uint32{2}},
		{"mount", func(idx *TransportIndex, id, parent uintptr) { idx.Mount(id, parent) }, func(sc TransportScopeSummary) []uint32 { return sc.MountParents }, []uint32{2}},
	}
	for _, rel := range relations {
		t.Run(rel.name, func(t *testing.T) {
			invalid := []struct {
				name        string
				id, related uintptr
			}{
				{"zero id", 0, 2},
				{"zero related", 1, 0},
			}
			if rel.name != "middleware" {
				invalid = append(invalid, struct {
					name        string
					id, related uintptr
				}{"self", 1, 1})
			}
			for _, tc := range invalid {
				var idx TransportIndex
				idx.Options(1)
				idx.Options(2)
				rel.run(&idx, tc.id, tc.related)
				summary := idx.ExportSummary("a.ts", model.LangTypeScript)
				if len(summary.Scopes) != 2 {
					t.Fatalf("%s: unexpected scope count %+v", tc.name, summary.Scopes)
				}
				for i, sc := range summary.Scopes {
					if len(rel.field(sc)) != 0 {
						t.Fatalf("%s: scope %d recorded unexpected relation %+v", tc.name, i, rel.field(sc))
					}
				}
				for _, probe := range []uintptr{1, 2} {
					if idx.IsLinked(probe) {
						t.Fatalf("%s: scope %d marked linked by invalid relation", tc.name, probe)
					}
				}
			}

			var idx TransportIndex
			idx.Options(1)
			idx.Options(2)
			rel.run(&idx, 1, 2)
			summary := idx.ExportSummary("a.ts", model.LangTypeScript)
			if len(summary.Scopes) != 2 || !slices.Equal(rel.field(summary.Scopes[0]), rel.wantList) {
				t.Fatalf("valid relation summary = %+v", summary.Scopes)
			}
			if len(rel.field(summary.Scopes[1])) != 0 {
				t.Fatalf("relation leaked to target scope: %+v", summary.Scopes[1])
			}
			if !idx.IsLinked(1) || !idx.IsLinked(2) || idx.IsLinked(0) || idx.IsLinked(99) {
				t.Fatal("IsLinked state mismatch after valid relation")
			}
		})
	}
}

func TestTransportIndexExportAndReExportValidation(t *testing.T) {
	var idx TransportIndex
	idx.Export("", 1, false)
	idx.Export("zero", 0, false)
	if got := idx.ExportSummary("a.ts", model.LangTypeScript); len(got.Scopes) != 0 || len(got.Exports) != 0 {
		t.Fatalf("invalid Export recorded state: %+v", got)
	}
	idx.Export("local", 3, true)
	got := idx.ExportSummary("a.ts", model.LangTypeScript)
	exp, ok := got.Exports["local"]
	if !ok || exp.LocalID != 1 || !exp.IsFactory || exp.Name != "local" {
		t.Fatalf("valid export = %+v (present=%v)", exp, ok)
	}

	target := TransportSymbol{File: "other.ts", Name: "original"}
	invalidReExports := []struct {
		name   string
		alias  string
		target TransportSymbol
	}{
		{"empty alias", "", target},
		{"empty file", "alias", TransportSymbol{File: "", Name: "original"}},
		{"empty target name", "alias", TransportSymbol{File: "other.ts", Name: ""}},
	}
	for _, tc := range invalidReExports {
		var reTransport TransportIndex
		reTransport.ReExport(tc.alias, tc.target)
		summary := reTransport.ExportSummary("a.ts", model.LangTypeScript)
		if len(summary.Exports) != 0 {
			t.Fatalf("%s: invalid re-export recorded %+v", tc.name, summary.Exports)
		}
	}
	var reIdx TransportIndex
	reIdx.ReExport("first", target)
	reIdx.ReExport("second", TransportSymbol{File: "third.ts", Name: "dest"})
	reSummary := reIdx.ExportSummary("a.ts", model.LangTypeScript)
	if len(reSummary.Exports) != 2 {
		t.Fatalf("re-export map lost entries: %+v", reSummary.Exports)
	}
	if got := reSummary.Exports["first"]; got.LocalID != 0 || got.ReExport != target || got.Name != "first" {
		t.Fatalf("first re-export = %+v", got)
	}
}

func TestTransportIndexWrapAndMountImportValidation(t *testing.T) {
	validSym := TransportSymbol{File: "wrapper.ts", Name: "wrap"}
	var idx TransportIndex
	idx.WrapImport(TransportSymbol{File: "", Name: "wrap"}, 1, 2)
	idx.WrapImport(validSym, 0, 2)
	idx.WrapImport(validSym, 1, 0)
	idx.WrapImport(validSym, 1, 1)
	if summary := idx.ExportSummary("a.ts", model.LangTypeScript); len(summary.Scopes) != 0 || len(summary.Wrappers) != 0 {
		t.Fatalf("invalid wrap imports recorded state: %+v", summary)
	}
	idx.WrapImport(validSym, 1, 2)
	summary := idx.ExportSummary("a.ts", model.LangTypeScript)
	if len(summary.Scopes) != 2 || len(summary.Wrappers) != 1 {
		t.Fatalf("valid wrap import summary = %+v", summary)
	}
	if w := summary.Wrappers[0]; w.Target != validSym || w.AppID != 1 || w.CallID != 2 {
		t.Fatalf("wrapper edge = %+v", w)
	}

	var mountIdx TransportIndex
	mountIdx.MountImport(TransportSymbol{File: "", Name: "x"}, 1)
	mountIdx.MountImport(TransportSymbol{File: "f.ts", Name: ""}, 1)
	mountIdx.MountImport(validSym, 0)
	if summary := mountIdx.ExportSummary("a.ts", model.LangTypeScript); len(summary.Scopes) != 0 || len(summary.Mounts) != 0 {
		t.Fatalf("invalid mount imports recorded state: %+v", summary)
	}
	mountIdx.MountImport(validSym, 1)
	summary = mountIdx.ExportSummary("a.ts", model.LangTypeScript)
	if len(summary.Scopes) != 1 || len(summary.Mounts) != 1 {
		t.Fatalf("valid mount import summary = %+v", summary)
	}
	if m := summary.Mounts[0]; m.Target != validSym || m.ParentID != 1 {
		t.Fatalf("mount import edge = %+v", m)
	}
}

func TestTransportIndexExportSummaryNilCollectionsAndExposureFilter(t *testing.T) {
	var empty TransportIndex
	empty.Options(1)
	summary := empty.ExportSummary("a.ts", model.LangTypeScript)
	if len(summary.Scopes) != 1 {
		t.Fatalf("scopes = %+v", summary.Scopes)
	}
	sc := summary.Scopes[0]
	if sc.Parents != nil || sc.ExposureParents != nil || sc.Middleware != nil || sc.MountParents != nil {
		t.Fatalf("empty scope relations must stay nil: %+v", sc)
	}
	if summary.Exports != nil || summary.Mounts != nil || summary.Sites != nil || summary.Wrappers != nil {
		t.Fatalf("empty module collections must stay nil: %+v", summary)
	}

	var idx TransportIndex
	idx.Options(1)
	idx.Options(2)
	idx.InheritExposureOnly(1, 99)
	summary = idx.ExportSummary("a.ts", model.LangTypeScript)
	if len(summary.Scopes[0].ExposureParents) != 0 {
		t.Fatalf("unknown exposure parent leaked: %+v", summary.Scopes[0].ExposureParents)
	}
	idx.InheritExposureOnly(1, 2)
	summary = idx.ExportSummary("a.ts", model.LangTypeScript)
	if !slices.Equal(summary.Scopes[0].ExposureParents, []uint32{2}) {
		t.Fatalf("exposure parent mapping = %+v", summary.Scopes[0].ExposureParents)
	}
}

func TestTransportIndexFinishWithoutSites(t *testing.T) {
	var empty TransportIndex
	remaining := 1 << 20
	if got := empty.Finish(t.Context(), model.LangTypeScript, &remaining); got != nil {
		t.Fatalf("Finish without sites = %+v, want nil", got)
	}
	var idx TransportIndex
	loc := model.Location{Path: "server.ts", StartLine: 4}
	idx.Declare(1, "stdio", loc)
	remaining = 1 << 20
	got := idx.Finish(t.Context(), model.LangTypeScript, &remaining)
	if len(got) != 1 || got[0].Kind != "stdio" || got[0].Location != loc {
		t.Fatalf("Finish with site = %+v", got)
	}
}

func TestLoopbackHostClassification(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST.", " localhost. ", "127.0.0.1", "127.255.255.1", "::1", "[::1]"} {
		if !IsLoopbackHost(host) {
			t.Errorf("IsLoopbackHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"", "example.com", "10.0.0.1", "192.0.2.1", "::2", "[::2]", "localhost.example"} {
		if IsLoopbackHost(host) {
			t.Errorf("IsLoopbackHost(%q) = true, want false", host)
		}
	}
	if !isLoopbackEffectiveHost(nil, true) || isLoopbackEffectiveHost(nil, false) {
		t.Fatal("nil host must use defaultLoopback flag")
	}
	loop := "127.0.0.1"
	remote := "192.0.2.1"
	if !isLoopbackEffectiveHost(&loop, false) || isLoopbackEffectiveHost(&remote, true) {
		t.Fatal("explicit host must override defaultLoopback")
	}
}

func TestOAuthAndPrefixHelperBoundaries(t *testing.T) {
	for _, tc := range []struct {
		prefix, target string
		want           bool
	}{
		{"", "/", false},
		{"/", "", false},
		{"/", "/", true},
		{"//", "/mcp", true},
		{"/mcp", "/mcp/", true},
		{"/mcp/", "/mcp", true},
		{"/mcp2", "/mcp", false},
	} {
		if got := PathPrefixCovers(tc.prefix, tc.target); got != tc.want {
			t.Errorf("PathPrefixCovers(%q, %q) = %v, want %v", tc.prefix, tc.target, got, tc.want)
		}
	}

	for _, tc := range []struct {
		uri  string
		want bool
	}{
		{"https://*.example.com/callback", true},
		{"http://*.example.com/*", true},
		{"ftp://*.example.com/callback", false},
		{"https://app.example.com/*.example.com", false},
		{"http://*.exa%mple.com/cb", false},
	} {
		if got := IsWildcardRedirectURI(tc.uri); got != tc.want {
			t.Errorf("IsWildcardRedirectURI(%q) = %v, want %v", tc.uri, got, tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"http://a", true},
		{"http://example.com", true},
		{"http://exa\x7fmple.com", false},
		{"https://example.com", false},
	} {
		if got := IsNonLoopbackHTTPURL(tc.raw); got != tc.want {
			t.Errorf("IsNonLoopbackHTTPURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
