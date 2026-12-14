package facts

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestCallChainBounds(t *testing.T) {
	const id = "py:app.py:entry"
	var nodes [6]FunctionSummary
	for i := range nodes {
		name := fmt.Sprintf("arg%d", i)
		loc := model.Location{Path: "app.py", StartLine: 1 + i, EndLine: 1 + i, StartColumn: 1, EndColumn: 5}
		nodes[i] = FunctionSummary{Path: "app.py", Name: fmt.Sprintf("f%d", i), Params: []Formal{{Name: name, Span: loc}},
			Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "fs-read", Span: loc, NormalizedCallee: "read"}, Input: Slot{Position: 1}}}}
	}
	for i := 1; i < len(nodes); i++ {
		nodes[i-1].Edges = []CallEdge{{Local: &nodes[i], Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}}}}
	}
	// Closing the active cycle must leave sibling calls reachable.
	nodes[2].Edges = append([]CallEdge{{Local: &nodes[1]}}, nodes[2].Edges...)
	s := Surface{ID: id, ToolID: id, Location: nodes[0].Params[0].Span, EntryParam: func(Slot) string { return "input" }}
	var result Result
	budget := 1 << 20
	Propagate(t.Context(), &nodes[0], s, nil, &result, &budget)
	if len(result.Matches) != 4 || !slices.Equal(result.CrossFileHelperCalls, []model.HelperCall{{ToolID: id, CalleeModule: "app.py"}}) {
		t.Fatalf("%+v", result)
	}
	want := []string{"f0(input)"}
	for i, m := range result.Matches {
		want = append(want, fmt.Sprintf("app.py:f%d(arg%d)", i+1, i+1))
		if !slices.Equal(m.CallChain, append(slices.Clone(want), "read")) || m.SurfaceID != id || m.ToolID != id || m.HandlerSpan != s.Location || m.Span != nodes[i+1].Sinks[0].Match.Span || m.TaintedParameter != "input" {
			t.Fatalf("hop %d: %+v", i+1, m)
		}
	}
	report := model.ScanReport{Coverage: model.Coverage{AnalysisLimits: model.AnalysisLimits{CrossFileHelperCalls: result.CrossFileHelperCalls}}}
	report.ApplyPolicy(model.Policy{Strict: true})
	if !report.Summary.CoverageComplete || report.Summary.AnalysisExitCode != 0 {
		t.Fatal(report.Summary)
	}
}

func TestCallChainEdgeBudgetIsPerSurface(t *testing.T) {
	entry := FunctionSummary{Path: "app.ts"}
	var calls int
	resolve := func(file, _, name string, _ bool) *FunctionSummary {
		calls++
		return &FunctionSummary{Path: file, Name: name, Sinks: []FunctionSink{{Match: opengrep.SinkMatch{
			RuleID: "fs-write", Span: model.Location{Path: file, StartLine: calls}, NormalizedCallee: "write"}}}}
	}
	for i := range 65 {
		entry.Edges = append(entry.Edges, CallEdge{File: "helpers.ts", Export: fmt.Sprintf("h%d", i)})
	}
	for _, id := range []string{"one", "two"} {
		calls = 0
		budget := 1 << 20
		var r Result
		Propagate(t.Context(), &entry, Surface{ID: id, Name: id, ToolID: id}, resolve, &r, &budget)
		if len(r.Matches) != 64 || calls != 64 || !slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{{ToolID: id, CalleeModule: "helpers.ts"}}) {
			t.Fatalf("calls=%d matches=%d limits=%v", calls, len(r.Matches), r.CrossFileHelperCalls)
		}
	}
}

func TestCallChainInterfileOverlap(t *testing.T) {
	param := func(name, path string, col int) Formal {
		return Formal{Name: name, Span: model.Location{Path: path, StartLine: 1, EndLine: 1, StartColumn: col, EndColumn: col + 1}}
	}
	entry := FunctionSummary{Path: "app.ts", Name: "entry", Params: []Formal{param("a", "app.ts", 1), param("b", "app.ts", 5)}}
	helper := FunctionSummary{Path: "inner.ts", Name: "inner", Params: []Formal{param("x", "inner.ts", 1)}}
	loc := model.Location{Path: "inner.ts", StartLine: 2, EndLine: 2, StartColumn: 3, EndColumn: 4}
	for _, origin := range []model.Location{entry.Params[0].Span, helper.Params[0].Span, entry.Params[1].Span} {
		helper.Sinks = append(helper.Sinks, FunctionSink{Input: Slot{Position: 1}, Match: opengrep.SinkMatch{RuleID: "fs-read", Span: loc, NormalizedCallee: "read", TaintTrace: []model.Location{origin}}})
	}
	for i := range entry.Params {
		entry.Edges = append(entry.Edges, CallEdge{Local: &helper, Args: []Forward{{From: Slot{Position: i + 1}, To: Slot{Position: 1}}}})
	}
	var r Result
	budget := 1 << 20
	for _, id := range []string{"one", "two"} {
		Propagate(t.Context(), &entry, Surface{ID: id, ToolID: id, EntryParam: func(s Slot) string { return entry.Params[s.Position-1].Name }}, nil, &r, &budget)
	}
	if len(r.Matches) != 4 {
		t.Fatalf("%+v", r)
	}
	for i, m := range r.Matches {
		if m.TaintedParameter != entry.Params[i%2].Name || m.SurfaceID != []string{"one", "two"}[i/2] {
			t.Fatal(m)
		}
	}
}

func TestCallChainActiveCycle(t *testing.T) {
	entry := FunctionSummary{Path: "app.py", Name: "entry"}
	a := FunctionSummary{Path: "a.py", Name: "a"}
	b := FunctionSummary{Path: "b.py", Name: "b"}
	entry.Edges = []CallEdge{{File: "a.py"}}
	a.Edges = []CallEdge{{File: "b.py"}}
	b.Edges = []CallEdge{{File: "a.py"}}
	b.Sinks = []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "network", NormalizedCallee: "send"}}}
	modules := map[string]*FunctionSummary{"a.py": &a, "b.py": &b}
	var lookups []string
	resolve := func(file, _, _ string, _ bool) *FunctionSummary {
		lookups = append(lookups, file)
		return modules[file]
	}
	var r Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, Surface{ID: "py:app.py:entry", ToolID: "py:app.py:entry"}, resolve, &r, &budget)
	if !slices.Equal(lookups, []string{"a.py", "b.py", "a.py"}) || len(r.CrossFileHelperCalls) != 0 || len(r.Matches) != 1 ||
		!slices.Equal(r.Matches[0].CallChain, []string{"entry()", "a.py:a()", "b.py:b()", "send"}) {
		t.Fatalf("lookups %v, result %+v", lookups, r)
	}
}

func TestCallChainClassMethodResolutionAndURLGuard(t *testing.T) {
	entryLoc := model.Location{Path: "server.ts", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 4}
	sinkLoc := model.Location{Path: "client.ts", StartLine: 5, EndLine: 5, StartColumn: 10, EndColumn: 13}
	entry := FunctionSummary{
		Path:   "server.ts",
		Name:   "fetch",
		Params: []Formal{{Name: "url", Span: entryLoc}},
		Edges: []CallEdge{
			{
				File: "client.ts", Class: "ApiClient", Export: "get",
				Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}},
			},
			{
				File: "client.ts", Class: "ApiClient", Export: "get",
				Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardAllowlist}},
			},
		},
	}
	method := FunctionSummary{
		Path:   "client.ts",
		Class:  "ApiClient",
		Name:   "get",
		Params: []Formal{{Name: "target", Span: sinkLoc}},
		Sinks: []FunctionSink{
			{Match: opengrep.SinkMatch{RuleID: "ssrf-url", Span: sinkLoc, NormalizedCallee: "fetch"}, Input: Slot{Position: 1}},
			{Match: opengrep.SinkMatch{RuleID: "ssrf-redirect-bypass", Span: sinkLoc, NormalizedCallee: "fetch"}, Input: Slot{Position: 1}},
		},
	}
	resolve := func(file, class, name string, _ bool) *FunctionSummary {
		if file == "client.ts" && class == "ApiClient" && name == "get" {
			return &method
		}
		return nil
	}
	s := Surface{ID: "ts:server.ts:fetch", ToolID: "ts:server.ts:fetch", Name: "fetch", Location: entryLoc, EntryParam: func(Slot) string { return "url" }}

	// Unguarded first edge propagates both ssrf-url and ssrf-redirect-bypass with Class.method label.
	var r Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, s, resolve, &r, &budget)
	if len(r.Matches) != 2 {
		t.Fatalf("matches = %+v, want 2", r.Matches)
	}
	for _, m := range r.Matches {
		want := []string{"fetch(url)", "client.ts:ApiClient.get(target)", "fetch"}
		if !slices.Equal(m.CallChain, want) || m.TaintedParameter != "url" {
			t.Fatalf("unexpected match %+v, want chain %v", m, want)
		}
	}

	// Guarded edge alone suppresses both ssrf-url and ssrf-redirect-bypass.
	guardedOnly := entry
	guardedOnly.Edges = entry.Edges[1:]
	var rg Result
	budget = 1 << 20
	Propagate(t.Context(), &guardedOnly, s, resolve, &rg, &budget)
	if len(rg.Matches) != 0 {
		t.Fatalf("expected URL-guarded edge to suppress ssrf-url and ssrf-redirect-bypass, got %+v", rg.Matches)
	}
}

func TestCallChainIPGuardSemantics(t *testing.T) {
	entryLoc := model.Location{Path: "server.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 4}
	redirSinkLoc := model.Location{Path: "client.py", StartLine: 4, EndLine: 4, StartColumn: 10, EndColumn: 16}
	safeSinkLoc := model.Location{Path: "client.py", StartLine: 7, EndLine: 7, StartColumn: 10, EndColumn: 16}
	s := Surface{ID: "py:server.py:t", ToolID: "py:server.py:t", Name: "t", Location: entryLoc, EntryParam: func(Slot) string { return "url" }}

	redirCallee := FunctionSummary{
		Path:   "client.py",
		Class:  "ApiClient",
		Name:   "fetch",
		Params: []Formal{{Name: "target", Span: redirSinkLoc}},
		Sinks: []FunctionSink{
			{Match: opengrep.SinkMatch{RuleID: "ssrf-url", Span: redirSinkLoc, NormalizedCallee: "requests.get"}, Input: Slot{Position: 1}, FollowsRedirect: true},
		},
	}
	safeCallee := FunctionSummary{
		Path:   "client.py",
		Class:  "ApiClient",
		Name:   "fetch_safe",
		Params: []Formal{{Name: "target", Span: safeSinkLoc}},
		Sinks: []FunctionSink{
			{Match: opengrep.SinkMatch{RuleID: "ssrf-url", Span: safeSinkLoc, NormalizedCallee: "requests.get"}, Input: Slot{Position: 1}, FollowsRedirect: false},
		},
	}
	alreadyRedirCallee := FunctionSummary{
		Path:   "client.py",
		Class:  "ApiClient",
		Name:   "fetch_redir",
		Params: []Formal{{Name: "target", Span: redirSinkLoc}},
		Sinks: []FunctionSink{
			{Match: opengrep.SinkMatch{RuleID: "ssrf-redirect-bypass", Span: redirSinkLoc, NormalizedCallee: "requests.get"}, Input: Slot{Position: 1}},
		},
	}

	// IP-guarded caller -> redirect-following callee rewrites ssrf-url to ssrf-redirect-bypass.
	ipToRedir := FunctionSummary{
		Path: "server.py", Name: "t", Params: []Formal{{Name: "url", Span: entryLoc}},
		Edges: []CallEdge{{Local: &redirCallee, Class: "ApiClient", Export: "fetch", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardIP}}}},
	}
	var r1 Result
	budget := 1 << 20
	Propagate(t.Context(), &ipToRedir, s, nil, &r1, &budget)
	if len(r1.Matches) != 1 || r1.Matches[0].RuleID != "ssrf-redirect-bypass" {
		t.Fatalf("IP-guarded -> redirect-following callee: got %+v, want single ssrf-redirect-bypass", r1.Matches)
	}

	// IP-guarded caller -> redirect-disabled callee emits clean (0 matches).
	ipToSafe := FunctionSummary{
		Path: "server.py", Name: "t", Params: []Formal{{Name: "url", Span: entryLoc}},
		Edges: []CallEdge{{Local: &safeCallee, Class: "ApiClient", Export: "fetch_safe", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardIP}}}},
	}
	var r2 Result
	budget = 1 << 20
	Propagate(t.Context(), &ipToSafe, s, nil, &r2, &budget)
	if len(r2.Matches) != 0 {
		t.Fatalf("IP-guarded -> redirect-disabled callee: got %+v, want 0", r2.Matches)
	}

	// IP-guarded caller -> callee already emitting ssrf-redirect-bypass preserves it.
	ipToAlreadyRedir := FunctionSummary{
		Path: "server.py", Name: "t", Params: []Formal{{Name: "url", Span: entryLoc}},
		Edges: []CallEdge{{Local: &alreadyRedirCallee, Class: "ApiClient", Export: "fetch_redir", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardIP}}}},
	}
	var r3 Result
	budget = 1 << 20
	Propagate(t.Context(), &ipToAlreadyRedir, s, nil, &r3, &budget)
	if len(r3.Matches) != 1 || r3.Matches[0].RuleID != "ssrf-redirect-bypass" {
		t.Fatalf("IP-guarded -> ssrf-redirect-bypass callee: got %+v, want single ssrf-redirect-bypass", r3.Matches)
	}

	// Multi-hop: IP guard in caller + literal allowlist in intermediate helper -> strongest (allowlist) blocks both.
	mid := FunctionSummary{
		Path: "mid.py", Name: "mid", Params: []Formal{{Name: "u", Span: entryLoc}},
		Edges: []CallEdge{{Local: &redirCallee, Class: "ApiClient", Export: "fetch", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardAllowlist}}}},
	}
	ipThenAllow := FunctionSummary{
		Path: "server.py", Name: "t", Params: []Formal{{Name: "url", Span: entryLoc}},
		Edges: []CallEdge{{Local: &mid, Export: "mid", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardIP}}}},
	}
	var r4 Result
	budget = 1 << 20
	Propagate(t.Context(), &ipThenAllow, s, nil, &r4, &budget)
	if len(r4.Matches) != 0 {
		t.Fatalf("IP guard + allowlist in chain: got %+v, want 0", r4.Matches)
	}
}
