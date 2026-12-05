package opengrep

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestTraceTreeLimits(t *testing.T) {
	chain := func(n int) string {
		return strings.Repeat(`[{"children":`, n) + "[]" + strings.Repeat("}]", n)
	}
	group := func(n int) string { return `{"children":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]}" }
	for _, tc := range []struct {
		name, trace string
		ok          bool
	}{
		{"at depth limit", chain(maxTraceDepth + 1), true},
		{"over depth limit", chain(maxTraceDepth + 2), false},
		{"at total node limit", "[" + group(31) + "," + group(31) + "]", true},
		{"over total node limit", "[" + group(31) + "," + group(32) + "]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var trace traceNodes
			err := json.Unmarshal([]byte(tc.trace), &trace)
			if (err == nil) != tc.ok {
				t.Fatalf("decode error %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestSkippedRulesOnScannedTarget(t *testing.T) {
	out, err := decodeScan([]byte(`{"results":[],"errors":[],"paths":{"scanned":["app.py"]},"skipped_rules":[{},{}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r, err := out.result([]string{"app.py"}, func(p string) (string, bool) { return p, p == "app.py" })
	if err != nil || len(r.FilesSkipped) != 0 || len(r.ParseErrors) != 1 || r.ParseErrors[0].Engine != "opengrep" ||
		r.ParseErrors[0].Path != "" || r.ParseErrors[0].Reason != "skipped_rules" {
		t.Fatalf("result %v, error %v", r, err)
	}
}

func TestCrossFileTraceManifest(t *testing.T) {
	s := snapshot(t, analyzer(t))
	node := func(kind, path string) string {
		return fmt.Sprintf(`{"kind":%q,"location":{"path":%q,"start":{"line":1,"col":1},"end":{"line":1,"col":2}}}`, kind, path)
	}
	nodes := []string{
		node("source", filepath.Join(s.Dir(), "benign.py")),
		node("through", "../read.py"),
		node("through", filepath.Join(filepath.Dir(s.Dir()), "read.py")),
		node("through", filepath.Join(s.Dir(), "unlisted.py")),
		node("sink_in_call", "../escape.py"),
		node("sink_in_call", "benign.py"),
		node("through", "ts_nosem.ts"),
		node("sink", "read.py"),
	}
	raw := fmt.Sprintf(`{"results":[{"check_id":"fs-read","path":"read.py","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"dataflow_trace":[%s]}}],"errors":[],"paths":{"scanned":["read.py","benign.py","ts_nosem.ts"]}}`, strings.Join(nodes, ","))
	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result(s.Files, s.RepoRelPath)
	want := []model.Location{
		{Path: "benign.py", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2},
		{Path: "ts_nosem.ts", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2},
	}
	if err != nil || len(result.Matches) != 1 || !slices.Equal(result.Matches[0].TaintTrace, want) {
		t.Fatalf("matches %+v, error %v", result.Matches, err)
	}
}

func TestFocusedInputSpan(t *testing.T) {
	for _, name := range []string{"$PATH", "$INPUT"} {
		t.Run(name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"results":[{"check_id":"cmd-exec","path":"app.py","start":{"line":3,"col":2},"end":{"line":3,"col":7},"extra":{"metavars":{%q:{"propagated_value":{"svalue_start":{"line":2,"col":3},"svalue_end":{"line":2,"col":8}}}}}}],"errors":[],"paths":{"scanned":["app.py"]}}`, name)
			out, err := decodeScan([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			result, err := out.result([]string{"app.py"}, func(p string) (string, bool) { return p, p == "app.py" })
			want := model.Location{Path: "app.py", StartLine: 2, StartColumn: 3, EndLine: 2, EndColumn: 8}
			if err != nil || len(result.Matches) != 1 || result.Matches[0].PathValueSpan != want {
				t.Fatalf("matches %+v, error %v", result.Matches, err)
			}
		})
	}
}
