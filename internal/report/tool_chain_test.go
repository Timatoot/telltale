package report

import (
	"bytes"
	"encoding/json"
	"html"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestChainCandidatesAndEvalSummaryOmitEmptyAndModeGating(t *testing.T) {
	base := emptyReport()
	baseJSON, err := RenderJSON(&base, "")
	if err != nil {
		t.Fatal(err)
	}
	baseTerm, err := RenderTerminal(&base, "", true)
	if err != nil {
		t.Fatal(err)
	}
	baseHTML, err := RenderHTML(&base, "")
	if err != nil {
		t.Fatal(err)
	}

	withEmpty := emptyReport()
	withEmpty.ChainCandidates = []model.ChainCandidate{}
	withEmpty.EvalSummary = &model.EvalSummary{}
	emptyJSON, err := RenderJSON(&withEmpty, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baseJSON, emptyJSON) || bytes.Contains(emptyJSON, []byte("chain_candidates")) || bytes.Contains(emptyJSON, []byte("eval_summary")) {
		t.Fatalf("empty additive fields changed JSON: %s", emptyJSON)
	}
	emptyTerm, err := RenderTerminal(&withEmpty, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baseTerm, emptyTerm) || strings.Contains(string(emptyTerm), "Eval summary") {
		t.Fatalf("empty additive fields changed terminal output: %q", emptyTerm)
	}
	emptyHTML, err := RenderHTML(&withEmpty, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baseHTML, emptyHTML) || strings.Contains(string(emptyHTML), "Eval summary") {
		t.Fatalf("empty additive fields changed HTML output: %s", emptyHTML)
	}

	for _, mode := range []string{"static", "verify", "probe"} {
		t.Run("suppress eval_summary in "+mode, func(t *testing.T) {
			base := emptyReport()
			base.Target.Mode = mode
			if mode == "probe" {
				base.Target.Endpoint = "https://example.test/mcp"
			}
			baseJSON, err := RenderJSON(&base, "")
			if err != nil {
				t.Fatal(err)
			}
			baseTerm, err := RenderTerminal(&base, "", true)
			if err != nil {
				t.Fatal(err)
			}
			baseHTML, err := RenderHTML(&base, "")
			if err != nil {
				t.Fatal(err)
			}

			withSummary := base
			withSummary.EvalSummary = &model.EvalSummary{
				CandidatesSelected:  2,
				CandidatesAttempted: 1,
				ConfirmedCount:      1,
				TokensUsed:          99,
				DependencyEdges:     []model.EvalDependencyEdge{{ProducerTool: "live:prod", ConsumerTool: "live:cons", Reason: "edge", Source: "static_chain"}},
			}
			raw, err := RenderJSON(&withSummary, "")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(baseJSON, raw) || bytes.Contains(raw, []byte("eval_summary")) {
				t.Fatalf("%s JSON emitted eval_summary: %s", mode, raw)
			}
			term, err := RenderTerminal(&withSummary, "", true)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(baseTerm, term) || strings.Contains(string(term), "Eval summary") {
				t.Fatalf("%s terminal emitted Eval summary: %q", mode, term)
			}
			page, err := RenderHTML(&withSummary, "")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(baseHTML, page) || strings.Contains(string(page), "Eval summary") {
				t.Fatalf("%s HTML emitted Eval summary: %s", mode, page)
			}
		})
	}

	evalBase := emptyReport()
	evalBase.Target.Mode = "eval"
	evalBaseJSON, err := RenderJSON(&evalBase, "")
	if err != nil {
		t.Fatal(err)
	}
	evalEmpty := evalBase
	evalEmpty.ChainCandidates = []model.ChainCandidate{}
	evalEmpty.EvalSummary = &model.EvalSummary{}
	evalEmptyJSON, err := RenderJSON(&evalEmpty, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(evalBaseJSON, evalEmptyJSON) || bytes.Contains(evalEmptyJSON, []byte("eval_summary")) {
		t.Fatalf("all-zero eval_summary was not omitted: %s", evalEmptyJSON)
	}
	evalNonEmpty := evalBase
	evalNonEmpty.EvalSummary = &model.EvalSummary{
		CandidatesSelected:  1,
		CandidatesAttempted: 1,
		ConfirmedCount:      1,
		TokensUsed:          12,
		DependencyEdges:     []model.EvalDependencyEdge{{ProducerTool: "live:prod", ConsumerTool: "live:cons", Reason: "edge", Source: "static_chain"}},
	}
	evalJSON, err := RenderJSON(&evalNonEmpty, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(evalJSON, []byte(`"eval_summary"`)) {
		t.Fatalf("eval mode omitted non-empty eval_summary: %s", evalJSON)
	}
	evalTerm, err := RenderTerminal(&evalNonEmpty, "", true)
	if err != nil || !strings.Contains(string(evalTerm), "Eval summary: candidates_selected=1 candidates_attempted=1 confirmed_count=1") {
		t.Fatalf("eval mode terminal omitted summary: %q, err=%v", evalTerm, err)
	}
	evalHTML, err := RenderHTML(&evalNonEmpty, "")
	if err != nil || !strings.Contains(string(evalHTML), "Eval summary: candidates selected 1") {
		t.Fatalf("eval mode HTML omitted summary: %s, err=%v", evalHTML, err)
	}
}

func TestChainCandidatesAndEvalSummaryProjectionSanitization(t *testing.T) {
	const (
		hostileText  = "\x1b[31m\u202e " + testCanary + " Bearer fictitious api_key=fixture-secret"
		hostileIdent = "\x1b[31m\u202e " + testCanary
	)
	r := emptyReport()
	r.Target.Mode = "eval"
	r.ChainCandidates = []model.ChainCandidate{{
		Kind:          "shared_state_sink" + hostileIdent,
		ProducerTools: []string{"live:b" + hostileIdent, "live:a"},
		ConsumerTool:  "live:consumer" + hostileIdent,
		SharedSymbol:  "server:STATE" + hostileText,
		LiteralKey:    "target" + hostileText,
		SourceParam:   "url" + hostileText,
		SinkRuleID:    "SSRF-UNRESTRICTED-URL" + hostileIdent,
		SinkCallee:    "fetch" + hostileText,
		TrifectaBits:  []string{"untrusted_input" + hostileIdent, "private_data"},
		TaintContext:  "control" + hostileText,
	}}
	r.EvalSummary = &model.EvalSummary{
		CandidatesSelected:  2,
		CandidatesAttempted: 2,
		ConfirmedCount:      1,
		ExhaustedCount:      1,
		SkippedCount:        1,
		TokensUsed:          77,
		DependencyEdges: []model.EvalDependencyEdge{
			{ProducerTool: "live:prod" + hostileIdent, ConsumerTool: "live:cons" + hostileIdent, Reason: "edge" + hostileText, Source: "llm" + hostileIdent},
			{ProducerTool: "live:prod", ConsumerTool: "live:cons", Reason: "static", Source: "static_chain"},
		},
	}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("renderer mutated input report: %v", err)
	}
	for _, forbidden := range []string{testCanary, "fictitious", "fixture-secret"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("JSON leaked %q: %s", forbidden, raw)
		}
	}
	if bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("JSON contained raw control or bidi runes: %s", raw)
	}

	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.ChainCandidates) != 1 {
		t.Fatalf("chain candidates = %+v", got.ChainCandidates)
	}
	c := got.ChainCandidates[0]
	for name, value := range map[string]string{
		"kind":         c.Kind,
		"shared":       c.SharedSymbol,
		"literal":      c.LiteralKey,
		"source_param": c.SourceParam,
		"sink_rule":    c.SinkRuleID,
		"sink_callee":  c.SinkCallee,
		"taint":        c.TaintContext,
	} {
		if !strings.Contains(value, "<U+001B>[31m<U+202E> [REDACTED]") || strings.ContainsAny(value, "\x1b\u202e") {
			t.Errorf("%s was not sanitized: %q", name, value)
		}
	}
	if len(c.ProducerTools) != 2 || c.ProducerTools[0] != "live:a" ||
		!strings.Contains(c.ProducerTools[1], "<U+001B>[31m<U+202E> [REDACTED]") ||
		!strings.Contains(c.ConsumerTool, "<U+001B>[31m<U+202E> [REDACTED]") {
		t.Fatalf("tool identifiers not sorted/sanitized: %+v", c)
	}
	if len(c.TrifectaBits) != 2 || c.TrifectaBits[0] != "private_data" ||
		!strings.Contains(c.TrifectaBits[1], "<U+001B>[31m<U+202E> [REDACTED]") {
		t.Fatalf("trifecta bits not sorted/sanitized: %+v", c.TrifectaBits)
	}
	for _, field := range []string{c.SharedSymbol, c.LiteralKey, c.SourceParam, c.SinkCallee, c.TaintContext} {
		if strings.Contains(field, "fictitious") || strings.Contains(field, "fixture-secret") {
			t.Fatalf("free-form chain field leaked credential: %q", field)
		}
	}

	if got.EvalSummary == nil || got.EvalSummary.CandidatesSelected != 2 || got.EvalSummary.CandidatesAttempted != 2 ||
		got.EvalSummary.ConfirmedCount != 1 || got.EvalSummary.ExhaustedCount != 1 ||
		got.EvalSummary.SkippedCount != 1 || got.EvalSummary.TokensUsed != 77 ||
		len(got.EvalSummary.DependencyEdges) != 2 {
		t.Fatalf("eval summary not preserved: %+v", got.EvalSummary)
	}
	if got.EvalSummary.DependencyEdges[0].Source != "static_chain" ||
		got.EvalSummary.DependencyEdges[0].Reason != "static" ||
		!strings.Contains(got.EvalSummary.DependencyEdges[1].Reason, "<U+001B>[31m<U+202E> [REDACTED]") ||
		!strings.Contains(got.EvalSummary.DependencyEdges[1].ProducerTool, "<U+001B>[31m<U+202E> [REDACTED]") ||
		strings.Contains(got.EvalSummary.DependencyEdges[1].Reason, "fictitious") ||
		strings.Contains(got.EvalSummary.DependencyEdges[1].Reason, "fixture-secret") {
		t.Fatalf("dependency edges not sorted/sanitized: %+v", got.EvalSummary.DependencyEdges)
	}

	term, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	const wantTerm = "Eval summary: candidates_selected=2 candidates_attempted=2 confirmed_count=1 exhausted_count=1 skipped_count=1 tokens_used=77 dependency_edges=2"
	if !strings.Contains(string(term), wantTerm) {
		t.Fatalf("terminal omitted eval summary metrics:\n%s", term)
	}
	if bytes.Contains(term, []byte(testCanary)) || bytes.ContainsAny(term, "\x1b\u202e") {
		t.Fatalf("terminal leaked hostile content: %q", term)
	}

	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	const wantHTML = "Eval summary: candidates selected 2, attempted 2, confirmed 1, exhausted 1, skipped 1, tokens used 77, dependency edges 2"
	if !strings.Contains(html.UnescapeString(string(page)), wantHTML) {
		t.Fatalf("HTML omitted eval summary metrics: %s", page)
	}
	if bytes.Contains(page, []byte(testCanary)) || bytes.ContainsAny(page, "\x1b\u202e") {
		t.Fatalf("HTML leaked hostile content: %s", page)
	}

	sarif, err := RenderSARIF(&r, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sarif, []byte("chain_candidates")) || bytes.Contains(sarif, []byte("eval_summary")) ||
		bytes.Contains(sarif, []byte(testCanary)) || bytes.ContainsAny(sarif, "\x1b\u202e") {
		t.Fatalf("SARIF leaked non-finding chain data: %s", sarif)
	}
}
