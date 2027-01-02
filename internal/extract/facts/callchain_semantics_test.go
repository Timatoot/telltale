package facts

import (
	"context"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestEnclosesContainmentBoundaries(t *testing.T) {
	outer := model.Location{Path: "a.py", StartLine: 5, StartColumn: 10, EndLine: 8, EndColumn: 20}
	for _, tc := range []struct {
		name  string
		inner model.Location
		want  bool
	}{
		{"identical span", outer, true},
		{"strictly inside", model.Location{Path: "a.py", StartLine: 6, StartColumn: 1, EndLine: 7, EndColumn: 2}, true},
		{"same start boundary", model.Location{Path: "a.py", StartLine: 5, StartColumn: 10, EndLine: 7, EndColumn: 2}, true},
		{"same end boundary", model.Location{Path: "a.py", StartLine: 6, StartColumn: 1, EndLine: 8, EndColumn: 20}, true},
		{"different path", model.Location{Path: "b.py", StartLine: 5, StartColumn: 10, EndLine: 8, EndColumn: 20}, false},
		{"starts before line", model.Location{Path: "a.py", StartLine: 4, StartColumn: 1, EndLine: 7, EndColumn: 2}, false},
		{"starts before column", model.Location{Path: "a.py", StartLine: 5, StartColumn: 9, EndLine: 7, EndColumn: 2}, false},
		{"ends after line", model.Location{Path: "a.py", StartLine: 6, StartColumn: 1, EndLine: 9, EndColumn: 1}, false},
		{"ends after column", model.Location{Path: "a.py", StartLine: 6, StartColumn: 1, EndLine: 8, EndColumn: 21}, false},
	} {
		if got := Encloses(outer, tc.inner); got != tc.want {
			t.Errorf("%s: Encloses(%+v, %+v) = %v, want %v", tc.name, outer, tc.inner, got, tc.want)
		}
	}
}

func directSinkFunction(name string, sinkLoc model.Location) FunctionSummary {
	return FunctionSummary{
		Path: "app.py", Name: name,
		Params: []Formal{{Name: "p", Span: model.Location{Path: "app.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 2}}},
		Sinks: []FunctionSink{{Match: opengrep.SinkMatch{
			RuleID: "fs-read", Span: sinkLoc, NormalizedCallee: "callee",
		}, Input: Slot{Position: 1}}},
	}
}

func TestCallChainDirectSinkBudgetAndContext(t *testing.T) {
	sinkLoc := model.Location{Path: "app.py", StartLine: 2, EndLine: 2, StartColumn: 3, EndColumn: 8}
	entry := directSinkFunction("directName", sinkLoc)
	surface := Surface{
		ID: "sid", Name: "surfaceName", ToolID: "",
		Location: surfaceLoc(), EntryParam: func(Slot) string { return "p" },
	}

	var result Result
	budget := 1000
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	// Propagate direct-loop 8 + emit 256 + name(10) + param(1) + ID(3) + callee(6).
	if budget != 716 {
		t.Fatalf("direct sink budget = %d, want 716", budget)
	}
	if len(result.Matches) != 1 || result.Matches[0].RuleID != "fs-read" || result.Matches[0].CallChain != nil {
		t.Fatalf("direct sink result = %+v", result.Matches)
	}

	// Exactly enough budget after the direct-loop charge emits at zero remainder.
	budget = 284
	result = Result{}
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 1 {
		t.Fatalf("exact direct budget suppressed match: %+v", result.Matches)
	}

	// With budget 8, the first check passes at zero but emit fails after charging.
	budget = 8
	result = Result{}
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 || budget != -276 {
		t.Fatalf("boundary direct budget = %d matches=%+v", budget, result.Matches)
	}

	// Canceled context aborts direct sink emission.
	budget = 1000
	result = Result{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Propagate(ctx, &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 {
		t.Fatalf("canceled context emitted direct sink: %+v", result.Matches)
	}

	// Tool surfaces do not emit entry-direct sinks.
	budget = 1000
	result = Result{}
	toolSurface := surface
	toolSurface.ToolID = "tool-id"
	Propagate(t.Context(), &entry, toolSurface, nil, &result, &budget)
	if len(result.Matches) != 0 {
		t.Fatalf("tool surface emitted entry-direct sink: %+v", result.Matches)
	}

	// Root parameter bounds reject out-of-range taint slots on the direct path.
	for _, pos := range []int{0, 2} {
		bad := entry
		bad.Sinks = []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "fs-read", Span: sinkLoc, NormalizedCallee: "callee"}, Input: Slot{Position: pos}}}
		budget = 1000
		result = Result{}
		Propagate(t.Context(), &bad, surface, nil, &result, &budget)
		if len(result.Matches) != 0 {
			t.Fatalf("out-of-range direct slot %d emitted %+v", pos, result.Matches)
		}
	}
}

func surfaceLoc() model.Location {
	return model.Location{Path: "app.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 4}
}

func TestCallChainDirectSinkBranchNarrowing(t *testing.T) {
	branch := model.Location{Path: "app.py", StartLine: 10, StartColumn: 1, EndLine: 20, EndColumn: 1}
	inside := FunctionSink{Match: opengrep.SinkMatch{RuleID: "network", Span: model.Location{Path: "app.py", StartLine: 12, EndLine: 12, StartColumn: 2, EndColumn: 8}, CallSpan: model.Location{Path: "app.py", StartLine: 12, EndLine: 12, StartColumn: 2, EndColumn: 8}, NormalizedCallee: "send"}}
	outside := FunctionSink{Match: opengrep.SinkMatch{RuleID: "network", Span: model.Location{Path: "app.py", StartLine: 25, EndLine: 25, StartColumn: 2, EndColumn: 8}, CallSpan: model.Location{Path: "app.py", StartLine: 25, EndLine: 25, StartColumn: 2, EndColumn: 8}, NormalizedCallee: "send"}}
	entry := FunctionSummary{Path: "app.py", Name: "entry", Sinks: []FunctionSink{inside, outside}}
	surface := Surface{ID: "sid", ToolID: "", Branch: &branch}

	var result Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 1 || result.Matches[0].Span != inside.Match.Span {
		t.Fatalf("branch-narrowed direct sinks = %+v", result.Matches)
	}

	surface.Branch = nil
	result = Result{}
	budget = 1 << 20
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 2 {
		t.Fatalf("unbranched direct sinks = %+v", result.Matches)
	}
}

func TestCallChainActiveCycleAndHelperLimitConditions(t *testing.T) {
	emptyTarget := func(name string) FunctionSummary {
		return FunctionSummary{Path: "app.py", Name: name}
	}
	sinkTarget := func(name string) FunctionSummary {
		return FunctionSummary{
			Path: "app.py", Name: name,
			Sinks: []FunctionSink{{Match: opengrep.SinkMatch{
				RuleID: "network", Span: model.Location{Path: "app.py", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 4}, NormalizedCallee: "net",
			}}},
		}
	}

	entryWith := func(edges ...CallEdge) FunctionSummary {
		return FunctionSummary{Path: "app.py", Name: "entry", Edges: edges}
	}
	surface := Surface{ID: "sid", ToolID: "tool"}

	t.Run("empty root target records helper limit", func(t *testing.T) {
		target := emptyTarget("empty")
		entry := entryWith(CallEdge{Local: &target, LimitModule: "modx"})
		var result Result
		budget := 1 << 20
		Propagate(t.Context(), &entry, surface, nil, &result, &budget)
		if !slices.Equal(result.CrossFileHelperCalls, []model.HelperCall{{ToolID: "sid", CalleeModule: "modx"}}) {
			t.Fatalf("helper calls = %+v", result.CrossFileHelperCalls)
		}
	})

	t.Run("nested empty target does not record root limit", func(t *testing.T) {
		leaf := emptyTarget("leaf")
		mid := FunctionSummary{Path: "app.py", Name: "mid", Edges: []CallEdge{{Local: &leaf, LimitModule: "leafa"}}}
		entry := entryWith(CallEdge{Local: &mid})
		var result Result
		budget := 1 << 20
		Propagate(t.Context(), &entry, surface, nil, &result, &budget)
		if len(result.CrossFileHelperCalls) != 0 {
			t.Fatalf("nested empty target recorded limit: %+v", result.CrossFileHelperCalls)
		}
	})

	t.Run("target with sink does not record helper limit", func(t *testing.T) {
		target := sinkTarget("sink")
		entry := entryWith(CallEdge{Local: &target, LimitModule: "sinkmod"})
		var result Result
		budget := 1 << 20
		Propagate(t.Context(), &entry, surface, nil, &result, &budget)
		if len(result.CrossFileHelperCalls) != 0 || len(result.Matches) != 1 {
			t.Fatalf("sink target result = %+v", result)
		}
	})

	t.Run("target with edges does not record helper limit", func(t *testing.T) {
		leaf := emptyTarget("leaf")
		mid := FunctionSummary{Path: "app.py", Name: "mid", Edges: []CallEdge{{Local: &leaf}}}
		entry := entryWith(CallEdge{Local: &mid, LimitModule: "midmod"})
		var result Result
		budget := 1 << 20
		Propagate(t.Context(), &entry, surface, nil, &result, &budget)
		if len(result.CrossFileHelperCalls) != 0 {
			t.Fatalf("edge target recorded limit: %+v", result.CrossFileHelperCalls)
		}
	})

	t.Run("empty limit module does not record helper limit", func(t *testing.T) {
		target := emptyTarget("empty")
		entry := entryWith(CallEdge{Local: &target})
		var result Result
		budget := 1 << 20
		Propagate(t.Context(), &entry, surface, nil, &result, &budget)
		if len(result.CrossFileHelperCalls) != 0 {
			t.Fatalf("empty limit module recorded: %+v", result.CrossFileHelperCalls)
		}
	})
}

func TestCallChainLimitBudgetDedupAndEmptyModule(t *testing.T) {
	budget := 1000
	result := Result{}
	tr := traversal{budget: &budget, result: &result, surface: Surface{ID: "sid"}, limits: map[string]bool{}}
	tr.limit("")
	if budget != 1000 || len(result.CrossFileHelperCalls) != 0 {
		t.Fatalf("empty module limit mutated state: budget=%d calls=%+v", budget, result.CrossFileHelperCalls)
	}
	tr.limit("modx")
	want := 1000 - (32 + len("modx") + len("sid"))
	if budget != want || len(result.CrossFileHelperCalls) != 1 || result.CrossFileHelperCalls[0].ToolID != "sid" || result.CrossFileHelperCalls[0].CalleeModule != "modx" {
		t.Fatalf("limit result: budget=%d want=%d calls=%+v", budget, want, result.CrossFileHelperCalls)
	}
	tr.limit("modx")
	if budget != want || len(result.CrossFileHelperCalls) != 1 {
		t.Fatalf("repeated limit charged again: budget=%d calls=%+v", budget, result.CrossFileHelperCalls)
	}
}

func TestCallChainSurfaceBranchAndResolverSemantics(t *testing.T) {
	branch := model.Location{Path: "app.ts", StartLine: 10, StartColumn: 1, EndLine: 20, EndColumn: 1}
	makeLoc := func(path string, line int) model.Location {
		return model.Location{Path: path, StartLine: line, EndLine: line, StartColumn: 1, EndColumn: 10}
	}
	leafSink := model.Location{Path: "leaf.ts", StartLine: 3, EndLine: 3, StartColumn: 1, EndColumn: 10}
	leaf := FunctionSummary{Path: "leaf.ts", Name: "leaf", Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "network", Span: leafSink, NormalizedCallee: "net"}}}}
	mid := FunctionSummary{Path: "mid.ts", Name: "mid", Edges: []CallEdge{{Local: &leaf, Span: makeLoc("mid.ts", 3)}}}
	outsideSink := FunctionSummary{Path: "app.ts", Name: "outside", Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "network", Span: makeLoc("app.ts", 30), NormalizedCallee: "net"}}}}
	entry := FunctionSummary{Path: "app.ts", Name: "entry", Edges: []CallEdge{
		{Local: &mid, Span: makeLoc("app.ts", 12)},
		{Local: &outsideSink, Span: makeLoc("app.ts", 30)},
	}}
	surface := Surface{ID: "sid", Name: "entry", ToolID: "tool", Branch: &branch}
	var result Result
	budget := 1 << 20
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 1 || result.Matches[0].Span != leafSink {
		t.Fatalf("branch narrowing emitted %+v", result.Matches)
	}

	// A local target is used even when the edge also names an external file.
	localTarget := FunctionSummary{Path: "app.ts", Name: "local", Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "network", Span: makeLoc("app.ts", 5), NormalizedCallee: "net"}}}}
	entryLocal := FunctionSummary{Path: "app.ts", Name: "entry", Edges: []CallEdge{{Local: &localTarget, File: "other.ts"}}}
	resolveCalls := 0
	resolve := func(string, string, string, bool) *FunctionSummary {
		resolveCalls++
		return nil
	}
	result = Result{}
	budget = 1 << 20
	Propagate(t.Context(), &entryLocal, Surface{ID: "sid", ToolID: "tool"}, resolve, &result, &budget)
	if len(result.Matches) != 1 || resolveCalls != 0 {
		t.Fatalf("local target overridden by resolver: matches=%+v calls=%d", result.Matches, resolveCalls)
	}
}

func TestCallChainWalkBudgetBoundaries(t *testing.T) {
	sinkLoc := model.Location{Path: "app.py", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 4}
	target := FunctionSummary{
		Path: "app.py", Name: "target",
		Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "network", Span: sinkLoc, NormalizedCallee: "net"}}},
	}
	entry := FunctionSummary{Path: "app.py", Name: "e", Edges: []CallEdge{{Local: &target}}}
	surface := Surface{ID: "sid", ToolID: "tool"}

	// Canceled context breaks walk after charging the edge attempt.
	budget := 1000
	var result Result
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Propagate(ctx, &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 || budget != 999 {
		t.Fatalf("canceled walk: budget=%d matches=%+v", budget, result.Matches)
	}

	// Budget exactly one continues the edge, charges the sink scan, and returns.
	budget = 1
	result = Result{}
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 || budget != -8 {
		t.Fatalf("one-budget walk: budget=%d matches=%+v", budget, result.Matches)
	}

	// Budget exactly ten reaches the sink loop boundary; emit still charges then aborts.
	budget = 10
	result = Result{}
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 || budget != 10-1-8-263 {
		t.Fatalf("ten-budget walk: budget=%d matches=%+v", budget, result.Matches)
	}

	// Canceled context observed at the sink-loop check aborts emission.
	seq := &sequenceContext{failAt: 2}
	budget = 1000
	result = Result{}
	Propagate(seq, &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 0 {
		t.Fatalf("sink-loop canceled walk emitted %+v", result.Matches)
	}
}

func TestCallChainTaintBudgetAndClassLabel(t *testing.T) {
	entryLoc := model.Location{Path: "app.py", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 2}
	helperLoc := model.Location{Path: "helper.py", StartLine: 3, EndLine: 3, StartColumn: 1, EndColumn: 7}
	helper := FunctionSummary{
		Path: "helper.py", Name: "helper", Params: []Formal{{Name: "target", Span: helperLoc}},
		Sinks: []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "fs-read", Span: helperLoc, NormalizedCallee: "callee"}, Input: Slot{Position: 1}}},
	}
	entry := FunctionSummary{
		Path: "app.py", Name: "entryName", Params: []Formal{{Name: "p", Span: entryLoc}},
		Edges: []CallEdge{{Local: &helper, Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}}}},
	}
	surface := Surface{ID: "sid", Name: "surface", ToolID: "tool", Location: entryLoc, EntryParam: func(Slot) string { return "p" }}

	var result Result
	budget := 1000
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 1 {
		t.Fatalf("taint chain matches = %+v", result.Matches)
	}
	// Edge 1 + sink scan 8 + callerSlot arg 1 + emit 275 + call-chain step 53.
	if budget != 662 {
		t.Fatalf("taint chain budget = %d, want 662", budget)
	}
	if got := result.Matches[0].CallChain; !slices.Equal(got, []string{"entryName(p)", "helper.py:helper(target)", "callee"}) {
		t.Fatalf("call chain = %v", got)
	}

	// Exactly the full cost leaves zero after the call-chain charge and still emits.
	budget = 338
	result = Result{}
	Propagate(t.Context(), &entry, surface, nil, &result, &budget)
	if len(result.Matches) != 1 || budget != 0 {
		t.Fatalf("exact chain budget = %d matches=%+v", budget, result.Matches)
	}

	// Only one of via.Class or fn.Class being set must not prefix a dot.
	classed := helper
	classed.Class = ""
	entryVia := entry
	entryVia.Edges = []CallEdge{{Local: &classed, Class: "ViaClass", Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}}}}
	budget = 1000
	result = Result{}
	Propagate(t.Context(), &entryVia, surface, nil, &result, &budget)
	if len(result.Matches) != 1 || !slices.Equal(result.Matches[0].CallChain, []string{"entryName(p)", "helper.py:helper(target)", "callee"}) {
		t.Fatalf("single-sided class label = %+v", result.Matches)
	}

	// Out-of-range intermediate parameter slots fail closed.
	for _, pos := range []int{0, 2} {
		bad := helper
		bad.Sinks = []FunctionSink{{Match: opengrep.SinkMatch{RuleID: "fs-read", Span: helperLoc, NormalizedCallee: "callee"}, Input: Slot{Position: pos}}}
		badEntry := entry
		badEntry.Edges = []CallEdge{{Local: &bad, Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}}}}
		budget = 1000
		result = Result{}
		Propagate(t.Context(), &badEntry, surface, nil, &result, &budget)
		if len(result.Matches) != 0 {
			t.Fatalf("intermediate slot %d emitted %+v", pos, result.Matches)
		}
	}
}

func TestCallerSlotForwardingSemantics(t *testing.T) {
	formal := func(name string, noPos, noKw bool) Formal {
		return Formal{Name: name, NoPositional: noPos, NoKeyword: noKw}
	}
	type slotCase struct {
		name       string
		formals    []Formal
		input      Slot
		args       []Forward
		ruleID     string
		wantSlot   Slot
		wantURL    URLGuard
		wantBudget int
	}
	cases := []slotCase{
		{
			name: "positional forward", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}},
			ruleID: "fs-read", wantSlot: Slot{Position: 1},
		},
		{
			name: "keyword forward", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1}, args: []Forward{{Keyword: "target", From: Slot{Position: 1}}},
			ruleID: "fs-read", wantSlot: Slot{Position: 1},
		},
		{
			name: "variadic formal rejects keyword", formals: []Formal{formal("target", false, true)},
			input: Slot{Position: 1}, args: []Forward{{Keyword: "target", From: Slot{Position: 1}}},
			ruleID: "fs-read",
		},
		{
			name: "keyword mismatch rejected", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1}, args: []Forward{{Keyword: "other", From: Slot{Position: 1}}},
			ruleID: "fs-read",
		},
		{
			name: "variadic formal rejects positional", formals: []Formal{formal("target", true, false)},
			input: Slot{Position: 1}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}},
			ruleID: "fs-read",
		},
		{
			name: "wrong positional target rejected", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 2}}},
			ruleID: "fs-read",
		},
		{
			name: "field mapped through unrestricted arg", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "mode"}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}},
			ruleID: "fs-read", wantSlot: Slot{Position: 1, Field: "mode"},
		},
		{
			name: "explicit field bypass keeps arg field", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "mode"}, args: []Forward{{From: Slot{Position: 1, Field: "mode"}, To: Slot{Position: 1, Field: "mode"}}},
			ruleID: "fs-read", wantSlot: Slot{Position: 1, Field: "mode"},
		},
		{
			name: "explicit destination field rejects mismatch", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "mode"}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1, Field: "other"}}},
			ruleID: "fs-read",
		},
		{
			name: "explicit value field rejects mapping", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "mode"}, args: []Forward{{From: Slot{Position: 1, Field: "explicit"}, To: Slot{Position: 1}}},
			ruleID: "fs-read",
		},
		{
			name: "duplicate matching args reject", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}, {From: Slot{Position: 2}, To: Slot{Position: 1}}},
			ruleID: "fs-read", wantBudget: 98,
		},
		{
			name: "ssrf guard captured on unchanged field", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "url"}, args: []Forward{{From: Slot{Position: 1, Field: "url"}, To: Slot{Position: 1, Field: "url"}, URLGuard: URLGuardAllowlist}},
			ruleID: "ssrf-url", wantSlot: Slot{Position: 1, Field: "url"}, wantURL: URLGuardAllowlist,
		},
		{
			name: "ssrf guard ignored when field changed", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "url"}, args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}, URLGuard: URLGuardAllowlist}},
			ruleID: "ssrf-url", wantSlot: Slot{Position: 1, Field: "url"},
		},
		{
			name: "non-ssrf rule ignores url guard", formals: []Formal{formal("target", false, false)},
			input: Slot{Position: 1, Field: "url"}, args: []Forward{{From: Slot{Position: 1, Field: "url"}, To: Slot{Position: 1, Field: "url"}, URLGuard: URLGuardAllowlist}},
			ruleID: "fs-read", wantSlot: Slot{Position: 1, Field: "url"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			budget := 100
			tr := traversal{budget: &budget}
			step := chainStep{
				fn:  &FunctionSummary{Params: tc.formals},
				via: &CallEdge{Args: tc.args},
			}
			wantBudget := tc.wantBudget
			if wantBudget == 0 {
				wantBudget = 99
			}
			got, guard := tr.callerSlot(step, tc.input, tc.ruleID)
			if got != tc.wantSlot || guard != tc.wantURL || budget != wantBudget {
				t.Fatalf("callerSlot = %+v guard=%v budget=%d, want %+v/%v/%d", got, guard, budget, tc.wantSlot, tc.wantURL, wantBudget)
			}
		})
	}

	// Budget boundaries in callerSlot fail closed.
	step := chainStep{fn: &FunctionSummary{Params: []Formal{formal("target", false, false)}}, via: &CallEdge{Args: []Forward{{From: Slot{Position: 1}, To: Slot{Position: 1}}}}}
	budget := 1
	tr := traversal{budget: &budget}
	if got, guard := tr.callerSlot(step, Slot{Position: 1}, "fs-read"); got.Position != 1 || guard != URLGuardNone || budget != 0 {
		t.Fatalf("zero-remaining callerSlot = %+v/%v budget=%d", got, guard, budget)
	}
	budget = 0
	tr = traversal{budget: &budget}
	if got, guard := tr.callerSlot(step, Slot{Position: 1}, "fs-read"); got != (Slot{}) || guard != URLGuardNone || budget != -1 {
		t.Fatalf("negative-remaining callerSlot = %+v/%v budget=%d", got, guard, budget)
	}
}

func TestContractArgSatisfiedSemantics(t *testing.T) {
	target := &FunctionSummary{Params: []Formal{{Name: "args"}}}
	via := &CallEdge{ContractArgs: []ContractArg{{Position: 1, ReadOnlyArgv: true}}}
	req := ContractRequirement{Slot: Slot{Position: 1}, ReadOnlyArgv: true}
	if !contractArgSatisfied([]ContractRequirement{req}, target, via) {
		t.Fatal("matching positional requirement not satisfied")
	}
	if contractArgSatisfied([]ContractRequirement{req}, nil, via) ||
		contractArgSatisfied([]ContractRequirement{req}, target, nil) {
		t.Fatal("nil target or via must not satisfy requirement")
	}
	for _, pos := range []int{0, 2} {
		bad := ContractRequirement{Slot: Slot{Position: pos}}
		if contractArgSatisfied([]ContractRequirement{bad}, target, via) {
			t.Fatalf("out-of-range requirement slot %d satisfied", pos)
		}
	}

	keywordVia := &CallEdge{ContractArgs: []ContractArg{{Keyword: "args", ReadOnlyArgv: true}}}
	if !contractArgSatisfied([]ContractRequirement{req}, target, keywordVia) {
		t.Fatal("matching keyword requirement not satisfied")
	}
	noKeywordTarget := &FunctionSummary{Params: []Formal{{Name: "args", NoKeyword: true}}}
	if contractArgSatisfied([]ContractRequirement{req}, noKeywordTarget, keywordVia) {
		t.Fatal("variadic target accepted keyword argument")
	}
	mismatchVia := &CallEdge{ContractArgs: []ContractArg{{Keyword: "other", ReadOnlyArgv: true}}}
	if contractArgSatisfied([]ContractRequirement{req}, target, mismatchVia) {
		t.Fatal("mismatched keyword argument satisfied requirement")
	}
	noPosTarget := &FunctionSummary{Params: []Formal{{Name: "args", NoPositional: true}}}
	if contractArgSatisfied([]ContractRequirement{req}, noPosTarget, via) {
		t.Fatal("variadic target accepted positional argument")
	}
	wrongPosVia := &CallEdge{ContractArgs: []ContractArg{{Position: 2, ReadOnlyArgv: true}}}
	if contractArgSatisfied([]ContractRequirement{req}, target, wrongPosVia) {
		t.Fatal("wrong positional argument satisfied requirement")
	}
}
