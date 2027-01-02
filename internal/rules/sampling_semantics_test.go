package rules

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestEvaluateSamplingIssueLanguageFallbackAndMatchRules(t *testing.T) {
	loc := model.Location{Path: "server.ts", StartLine: 4, StartColumn: 2, EndLine: 4, EndColumn: 20}
	explicit := []model.SamplingIssue{{
		Lang: model.LangPython, RuleID: samplingOvershare, Trigger: "sampling_context_all_servers",
		Location: loc, Detail: "all", Excerpt: "x",
	}}
	got := EvaluateSamplingIssues(explicit, nil, false)
	if len(got) != 1 || got[0].SurfaceID != model.SamplingIDForLanguage(model.LangPython, loc.Path, 1) {
		t.Fatalf("explicit language overwritten: %+v", got)
	}

	fallback := []model.SamplingIssue{{
		Lang: "", RuleID: samplingOvershare, Trigger: "sampling_context_all_servers",
		Location: model.Location{Path: "server.py", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 9},
		Detail:   "all", Excerpt: "x",
	}}
	got = EvaluateSamplingIssues(fallback, nil, false)
	if len(got) != 1 || got[0].SurfaceID != model.SamplingIDForLanguage(model.LangPython, "server.py", 1) {
		t.Fatalf("fallback language not applied: %+v", got)
	}

	// A non-sampling-system-prompt match must never emit a prompt taint finding.
	otherMatch := opengrep.SinkMatch{
		RuleID: "fs-read", Span: loc, TaintedParameter: "x",
	}
	if got := EvaluateSamplingIssues(nil, []opengrep.SinkMatch{otherMatch}, false); len(got) != 0 {
		t.Fatalf("wrong sampling rule emitted: %+v", got)
	}
	// A sampling match with no tainted parameter is ignored too.
	emptyTaint := opengrep.SinkMatch{RuleID: "sampling-system-prompt", Span: loc}
	if got := EvaluateSamplingIssues(nil, []opengrep.SinkMatch{emptyTaint}, false); len(got) != 0 {
		t.Fatalf("empty sampling taint emitted: %+v", got)
	}
}

func TestEvaluateSamplingItemsCompactionDistinctness(t *testing.T) {
	loc := model.Location{Path: "server.py", StartLine: 4, StartColumn: 1, EndLine: 4, EndColumn: 10}
	base := samplingFindingItem{
		lang: model.LangPython, ruleID: samplingOvershare, trigger: "sampling_context_all_servers",
		loc: loc, source: model.SourceTreeSitter, detail: "detail", excerpt: "excerpt",
	}
	mutate := func(fn func(*samplingFindingItem)) samplingFindingItem {
		item := base
		fn(&item)
		return item
	}
	cases := []struct {
		name   string
		second samplingFindingItem
	}{
		{"rule id differs", mutate(func(i *samplingFindingItem) { i.ruleID = samplingThisServer })},
		{"trigger differs", mutate(func(i *samplingFindingItem) { i.trigger = "other_trigger" })},
		{"location differs", mutate(func(i *samplingFindingItem) { i.loc.StartLine = 9 })},
		{"source differs", mutate(func(i *samplingFindingItem) { i.source = model.SourceOpengrep })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateSamplingItems([]samplingFindingItem{base, tc.second}, false)
			if len(got) != 2 {
				t.Fatalf("distinct sampling items collapsed: %+v", got)
			}
		})
	}
}

func TestEvaluateSamplingItemsDetailFallback(t *testing.T) {
	loc := model.Location{Path: "server.py", StartLine: 4, EndLine: 4, StartColumn: 1, EndColumn: 10}
	emptyDetail := samplingFindingItem{
		lang: model.LangPython, ruleID: samplingOvershare, trigger: "sampling_context_all_servers",
		loc: loc, source: model.SourceTreeSitter, detail: "", excerpt: "e",
	}
	got := evaluateSamplingItems([]samplingFindingItem{emptyDetail}, false)
	if len(got) != 1 || got[0].Evidence[0].Detail != "sampling_context_all_servers" {
		t.Fatalf("empty detail fallback = %+v", got)
	}
	customDetail := emptyDetail
	customDetail.detail = "custom detail"
	got = evaluateSamplingItems([]samplingFindingItem{customDetail}, false)
	if len(got) != 1 || got[0].Evidence[0].Detail != "custom detail" {
		t.Fatalf("custom detail overwritten = %+v", got)
	}
}
