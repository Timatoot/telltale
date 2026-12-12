package opengrep

import (
	"fmt"
	"testing"
)

func TestWeakGuardReasonMatchesSubRule(t *testing.T) {
	for _, prefix := range []string{"", "rules.", "rules.python.", "rules.typescript."} {
		for id, expected := range weakGuardSubRuleIDs {
			for _, reason := range []string{"", "lexical_only_no_realpath", "prefix_collision_no_sep", "uncanonicalized_join", "naive_dotdot_strip"} {
				data := fmt.Sprintf(`{"results":[{"check_id":%q,"path":"a.py","start":{"line":1,"col":1},"end":{"line":1,"col":2},"extra":{"metadata":{"guard_reason":%q}}}],"errors":[],"paths":{"scanned":["a.py"]}}`, prefix+id, reason)
				out, err := decodeScan([]byte(data))
				if err != nil {
					t.Fatal(err)
				}
				_, err = out.result([]string{"a.py"}, func(p string) (string, bool) { return p, p == "a.py" })
				if (err == nil) != (reason == expected) {
					t.Fatalf("%s %q: %v", prefix+id, reason, err)
				}
			}
		}
	}
	out, err := decodeScan([]byte(`{"results":[{"check_id":"fs-weak-guard","path":"a.py","start":{"line":1,"col":1},"end":{"line":1,"col":2}}],"errors":[],"paths":{"scanned":["a.py"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.result([]string{"a.py"}, func(p string) (string, bool) { return p, true }); err == nil {
		t.Fatal("missing reason accepted")
	}
}
