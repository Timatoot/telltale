package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestUnattributedLeadsSSRFRedirectBypassDeduplication(t *testing.T) {
	url := opengrep.SinkMatch{
		RuleID:           "ssrf-url",
		Span:             model.Location{Path: "app.py", StartLine: 3, StartColumn: 5, EndLine: 3, EndColumn: 8},
		TaintedParameter: "url",
	}
	otherSpan := url.Span
	otherSpan.EndColumn++
	for _, tc := range []struct {
		name          string
		redirectSpan  model.Location
		redirectParam string
		urlParam      string
		wantRules     []string
	}{
		{"same span and parameter", url.Span, "url", "url", []string{"ssrf-redirect-bypass"}},
		{"different parameter", url.Span, "other", "url", []string{"ssrf-redirect-bypass", "ssrf-url"}},
		{"different span", otherSpan, "url", "url", []string{"ssrf-redirect-bypass", "ssrf-url"}},
		{"unknown parameters", url.Span, "", "", []string{"ssrf-redirect-bypass", "ssrf-url"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generic := url
			generic.TaintedParameter = tc.urlParam
			redirect := opengrep.SinkMatch{
				RuleID:           "ssrf-redirect-bypass",
				Span:             tc.redirectSpan,
				TaintedParameter: tc.redirectParam,
			}
			for _, matches := range [][]opengrep.SinkMatch{{generic, redirect}, {redirect, generic}} {
				var gotRules []string
				for _, lead := range collectUnattributedLeads(matches, nil) {
					gotRules = append(gotRules, lead.RuleID)
				}
				if !slices.Equal(gotRules, tc.wantRules) {
					t.Errorf("got %v, want %v", gotRules, tc.wantRules)
				}
			}
		})
	}
}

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
