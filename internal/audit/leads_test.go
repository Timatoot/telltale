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

func TestUnattributedLeadSecretReturnLeak(t *testing.T) {
	m := opengrep.SinkMatch{
		RuleID: "secret-return-leak",
		Span:   model.Location{Path: "app.py", StartLine: 4, StartColumn: 12, EndLine: 4, EndColumn: 30},
	}
	got := collectUnattributedLeads([]opengrep.SinkMatch{m}, nil)
	if len(got) != 1 || got[0].RuleID != "secret-return-leak" ||
		got[0].Category != "secret_return_leak" || got[0].TaintedParameter != "" {
		t.Fatalf("secret-return-leak lead = %+v, want one parameterless secret_return_leak entry", got)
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

func TestUnattributedLeadsCapPriorityOrder(t *testing.T) {
	t.Run("cmd-exec beats cmd-arg-exec under cap", func(t *testing.T) {
		matches := make([]opengrep.SinkMatch, 0, maxUnattributedLeads+1)
		// Give cmd-arg-exec an earlier path so tie-breaking alone would pick it first.
		matches = append(matches, opengrep.SinkMatch{
			RuleID: "cmd-arg-exec",
			Span:   model.Location{Path: "a.py", StartLine: 1},
		})
		for i := 1; i <= maxUnattributedLeads; i++ {
			matches = append(matches, opengrep.SinkMatch{
				RuleID: "cmd-exec",
				Span:   model.Location{Path: "z.py", StartLine: i},
			})
		}
		got := collectUnattributedLeads(matches, nil)
		if len(got) != maxUnattributedLeads {
			t.Fatalf("len(got) = %d, want %d", len(got), maxUnattributedLeads)
		}
		for _, lead := range got {
			if lead.RuleID != "cmd-exec" {
				t.Fatalf("expected cmd-exec to outrank cmd-arg-exec, got %q", lead.RuleID)
			}
		}
	})

	t.Run("env-dynamic-lookup beats env-exposure under cap", func(t *testing.T) {
		matches := make([]opengrep.SinkMatch, 0, maxUnattributedLeads+1)
		matches = append(matches, opengrep.SinkMatch{
			RuleID: "env-exposure",
			Span:   model.Location{Path: "a.py", StartLine: 1},
		})
		for i := 1; i <= maxUnattributedLeads; i++ {
			matches = append(matches, opengrep.SinkMatch{
				RuleID: "env-dynamic-lookup",
				Span:   model.Location{Path: "z.py", StartLine: i},
			})
		}
		got := collectUnattributedLeads(matches, nil)
		if len(got) != maxUnattributedLeads {
			t.Fatalf("len(got) = %d, want %d", len(got), maxUnattributedLeads)
		}
		for _, lead := range got {
			if lead.RuleID != "env-dynamic-lookup" {
				t.Fatalf("expected env-dynamic-lookup to outrank env-exposure, got %q", lead.RuleID)
			}
		}
	})
}
