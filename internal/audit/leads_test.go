package audit

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestLeadParameterDisplay(t *testing.T) {
	long := strings.Repeat("x", 2048)
	for _, tc := range []struct{ path, raw, want string }{
		{"a.ts", "{page page url url}", "{page, url}"},
		{"a.js", "{ $id $id }", "{$id}"},
		{"a.ts", "page", "page"},
		{"a.ts", "{page, url}", "{page, url}"},
		{"a.ts", "{page page url other}", "{page page url other}"},
		{"a.ts", "{page page url}", "{page page url}"},
		{"a.ts", "{...rest ...rest}", "{...rest ...rest}"},
		{"a.py", "{page page}", "{page page}"},
		{"a.ts", "{" + long + " " + long + "}", "{" + long + " " + long + "}"},
	} {
		m := opengrep.SinkMatch{RuleID: "fs-read", Span: model.Location{Path: tc.path}, TaintedParameter: tc.raw}
		got := collectUnattributedLeads([]opengrep.SinkMatch{m}, nil)
		if len(got) != 1 || got[0].TaintedParameter != tc.want {
			t.Errorf("%s parameter %.50q yielded %+v, want %.50q", tc.path, tc.raw, got, tc.want)
		}
	}
}
