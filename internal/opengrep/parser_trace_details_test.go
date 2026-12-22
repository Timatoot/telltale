package opengrep

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestDecodeStructuredTraceFields(t *testing.T) {
	scanned := []string{"handler.ts", "helper.ts"}
	repoRel := func(p string) (string, bool) {
		return p, slices.Contains(scanned, p)
	}
	loc := func(path string, line, col, endLine, endCol int) string {
		return fmt.Sprintf(`{"path":%q,"start":{"line":%d,"col":%d},"end":{"line":%d,"col":%d}}`, path, line, col, endLine, endCol)
	}
	inner := fmt.Sprintf(`{"kind":"source_in_call","location":%s,"children":[{"kind":"source","location":%s},{"kind":"through","location":%s}]}`,
		loc("helper.ts", 12, 3, 12, 10), loc("helper.ts", 1, 10, 1, 14), loc("helper.ts", 2, 3, 2, 6))
	outer := fmt.Sprintf(`{"kind":"source_in_call","location":%s,"children":[%s,{"kind":"through","location":%s}]}`,
		loc("handler.ts", 5, 10, 5, 20), inner, loc("handler.ts", 6, 3, 6, 7))
	trace := fmt.Sprintf(`[%s,{"kind":"sink_in_call","location":%s,"children":[{"kind":"parameter","location":%s},{"kind":"sink","location":%s}]}]`,
		outer, loc("handler.ts", 8, 3, 8, 9), loc("helper.ts", 15, 2, 15, 8), loc("helper.ts", 17, 1, 17, 5))
	raw := fmt.Sprintf(`{"results":[{"check_id":"fs-read","path":"handler.ts","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"dataflow_trace":%s}}],"errors":[],"paths":{"scanned":["handler.ts","helper.ts"]}}`, trace)

	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result(scanned, repoRel)
	if err != nil || len(result.Matches) != 1 {
		t.Fatalf("matches=%+v err=%v", result.Matches, err)
	}
	m := result.Matches[0]
	wantCalls := []model.Location{
		{Path: "handler.ts", StartLine: 5, StartColumn: 10, EndLine: 5, EndColumn: 20},
		{Path: "helper.ts", StartLine: 12, StartColumn: 3, EndLine: 12, EndColumn: 10},
	}
	wantSinkParams := []model.Location{
		{Path: "helper.ts", StartLine: 15, StartColumn: 2, EndLine: 15, EndColumn: 8},
	}
	wantTrace := []model.Location{
		{Path: "helper.ts", StartLine: 1, StartColumn: 10, EndLine: 1, EndColumn: 14},
		{Path: "helper.ts", StartLine: 2, StartColumn: 3, EndLine: 2, EndColumn: 6},
		{Path: "handler.ts", StartLine: 6, StartColumn: 3, EndLine: 6, EndColumn: 7},
		{Path: "handler.ts", StartLine: 8, StartColumn: 3, EndLine: 8, EndColumn: 9},
	}
	if !slices.Equal(m.SourceCalls, wantCalls) {
		t.Fatalf("SourceCalls=%+v, want %+v", m.SourceCalls, wantCalls)
	}
	if !slices.Equal(m.SinkParams, wantSinkParams) {
		t.Fatalf("SinkParams=%+v, want %+v", m.SinkParams, wantSinkParams)
	}
	if !slices.Equal(m.TaintTrace, wantTrace) {
		t.Fatalf("TaintTrace=%+v, want %+v", m.TaintTrace, wantTrace)
	}
}

func TestDecodeSingleSourceInCall(t *testing.T) {
	loc := func(line, col, endCol int) string {
		return fmt.Sprintf(`{"path":"app.py","start":{"line":%d,"col":%d},"end":{"line":%d,"col":%d}}`, line, col, line, endCol)
	}
	trace := fmt.Sprintf(`[{"kind":"source_in_call","location":%s,"children":[{"kind":"source","location":%s}]}]`,
		loc(4, 2, 8), loc(1, 10, 16))
	raw := fmt.Sprintf(`{"results":[{"check_id":"fs-read","path":"app.py","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"dataflow_trace":%s}}],"errors":[],"paths":{"scanned":["app.py"]}}`, trace)
	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result([]string{"app.py"}, func(p string) (string, bool) { return p, p == "app.py" })
	if err != nil || len(result.Matches) != 1 {
		t.Fatalf("matches=%+v err=%v", result.Matches, err)
	}
	m := result.Matches[0]
	wantCalls := []model.Location{{Path: "app.py", StartLine: 4, StartColumn: 2, EndLine: 4, EndColumn: 8}}
	wantTrace := []model.Location{{Path: "app.py", StartLine: 1, StartColumn: 10, EndLine: 1, EndColumn: 16}}
	if !slices.Equal(m.SourceCalls, wantCalls) || !slices.Equal(m.TaintTrace, wantTrace) {
		t.Fatalf("SourceCalls=%+v TaintTrace=%+v", m.SourceCalls, m.TaintTrace)
	}
	// Keep the legacy trace-only collector consistent with the detailed one.
	var legacy []model.Location
	collectTrace(out.Results[0].Extra.DataflowTrace, func(p string) (string, bool) { return p, true }, 0, &legacy)
	if !slices.Equal(legacy, wantTrace) {
		t.Fatalf("legacy trace=%+v, want %+v", legacy, wantTrace)
	}
}

func TestDecodeStructuredTraceFiltering(t *testing.T) {
	scanned := []string{"app.py"}
	repoRel := map[string]bool{"app.py": true}
	loc := func(path string, line, col, endLine, endCol int) string {
		return fmt.Sprintf(`{"path":%q,"start":{"line":%d,"col":%d},"end":{"line":%d,"col":%d}}`, path, line, col, endLine, endCol)
	}
	trace := fmt.Sprintf(`[
		{"kind":"source_in_call","location":%s,"children":[]},
		{"kind":"source_in_call","location":%s,"children":[]},
		{"kind":"source_in_call","location":%s,"children":[]},
		{"kind":"sink_in_call","location":%s,"children":[
			{"kind":"parameter","location":%s},
			{"kind":"parameter","location":%s},
			{"kind":"parameter","location":%s},
			{"kind":"parameter","location":%s}
		]}
	]`,
		loc("../escape.py", 1, 1, 1, 2),
		loc("app.py", 0, 1, 0, 2),
		loc("app.py", 4, 2, 4, 6),
		loc("app.py", 10, 1, 10, 4),
		loc("outside.py", 2, 1, 2, 2),
		loc("app.py", 3, 0, 3, 2),
		loc("app.py", 7, 5, 7, 9),
		loc("app.py", 8, 2, 8, 8),
	)
	raw := fmt.Sprintf(`{"results":[{"check_id":"fs-read","path":"app.py","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"dataflow_trace":%s}}],"errors":[],"paths":{"scanned":["app.py"]}}`, trace)
	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result(scanned, func(p string) (string, bool) {
		if !repoRel[p] {
			return "", false
		}
		return p, true
	})
	if err != nil || len(result.Matches) != 1 {
		t.Fatalf("matches=%+v err=%v", result.Matches, err)
	}
	m := result.Matches[0]
	wantCalls := []model.Location{{Path: "app.py", StartLine: 4, StartColumn: 2, EndLine: 4, EndColumn: 6}}
	wantParams := []model.Location{
		{Path: "app.py", StartLine: 7, StartColumn: 5, EndLine: 7, EndColumn: 9},
		{Path: "app.py", StartLine: 8, StartColumn: 2, EndLine: 8, EndColumn: 8},
	}
	if !slices.Equal(m.SourceCalls, wantCalls) || !slices.Equal(m.SinkParams, wantParams) {
		t.Fatalf("SourceCalls=%+v SinkParams=%+v", m.SourceCalls, m.SinkParams)
	}
}

func TestStructuredTraceBounds(t *testing.T) {
	var nodes traceNodes
	for i := 0; i < maxTraceSpans+10; i++ {
		nodes = append(nodes, traceNode{Kind: "source_in_call"})
		nodes[i].Location.Path = "app.py"
		nodes[i].Location.Start = position{Line: 1, Col: i + 1}
		nodes[i].Location.End = position{Line: 1, Col: i + 2}
	}
	var c traceCollection
	collectTraceDetails(nodes, func(p string) (string, bool) { return p, true }, 0, false, &c)
	if len(c.sourceCalls) != maxTraceSpans {
		t.Fatalf("source calls=%d, want %d", len(c.sourceCalls), maxTraceSpans)
	}
	// Deeply nested nodes stop at the depth cap.
	var deep traceNode
	root := &deep
	for i := 0; i < maxTraceDepth+5; i++ {
		child := traceNode{Kind: "source_in_call"}
		root.Children = traceNodes{child}
		root = &root.Children[0]
	}
	c = traceCollection{}
	collectTraceDetails(traceNodes{deep}, func(p string) (string, bool) { return p, true }, 0, false, &c)
	if len(c.sourceCalls) > maxTraceDepth+1 {
		t.Fatalf("depth-bounded source calls=%d", len(c.sourceCalls))
	}
}

func TestStructuredTraceSortingAndDedup(t *testing.T) {
	span := model.Location{Path: "app.py", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2}
	callA := model.Location{Path: "app.py", StartLine: 5, StartColumn: 1, EndLine: 5, EndColumn: 4}
	callB := model.Location{Path: "app.py", StartLine: 6, StartColumn: 1, EndLine: 6, EndColumn: 4}
	paramA := model.Location{Path: "app.py", StartLine: 9, StartColumn: 1, EndLine: 9, EndColumn: 4}
	paramB := model.Location{Path: "app.py", StartLine: 10, StartColumn: 1, EndLine: 10, EndColumn: 4}
	base := SinkMatch{RuleID: "fs-read", Span: span, TaintedParameter: "p"}
	withCallA := base
	withCallA.SourceCalls = []model.Location{callA}
	withCallB := base
	withCallB.SourceCalls = []model.Location{callB}
	withParamA := base
	withParamA.SinkParams = []model.Location{paramA}
	withParamB := base
	withParamB.SinkParams = []model.Location{paramB}

	if equalSinkMatch(withCallA, withCallB) || equalSinkMatch(withParamA, withParamB) || equalSinkMatch(withCallA, base) {
		t.Fatal("structured fields must participate in equality")
	}
	merged := mergeResults([]Result{{Matches: []SinkMatch{withParamB, withCallB, withParamA, withCallA, withCallA, base}}, {Matches: []SinkMatch{withCallA}}})
	want := []SinkMatch{base, withParamA, withParamB, withCallA, withCallB}
	if len(merged.Matches) != len(want) {
		t.Fatalf("merged matches=%d, want %d: %+v", len(merged.Matches), len(want), merged.Matches)
	}
	for i := range want {
		if !equalSinkMatch(merged.Matches[i], want[i]) {
			t.Fatalf("merged[%d]=%+v, want %+v", i, merged.Matches[i], want[i])
		}
	}
	// Input order must not affect the result.
	reversed := []SinkMatch{withCallB, withCallA, withParamB, withParamA, base}
	sortMatches(reversed)
	for i := range want {
		if !equalSinkMatch(reversed[i], want[i]) {
			t.Fatalf("sorted[%d]=%+v, want %+v", i, reversed[i], want[i])
		}
	}
}
