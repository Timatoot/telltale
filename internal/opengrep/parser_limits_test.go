package opengrep

import (
	"encoding/json"
	"strings"
	"testing"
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
