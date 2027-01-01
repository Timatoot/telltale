package opengrep

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSamplingRuleParserRegistration(t *testing.T) {
	match := SinkMatch{RuleID: "sampling-system-prompt"}
	if !match.IsTaintRule() || !match.IsSamplingRule() || match.IsOAuthRule() ||
		match.Category() != "sampling_system_prompt" {
		t.Fatalf("unexpected sampling rule classification: %+v", match)
	}
	if (SinkMatch{RuleID: "oauth-open-redirect"}).IsSamplingRule() {
		t.Fatal("OAuth rule classified as sampling rule")
	}
	if canonical, ok := normalizeRuleID("rules.python.sampling-system-prompt"); !ok || canonical != "sampling-system-prompt" {
		t.Fatalf("normalizeRuleID sampling-system-prompt = %q, %v", canonical, ok)
	}
	raw := `{"results":[{"check_id":"rules.typescript.sampling-system-prompt","path":"server.ts","start":{"line":2,"col":5},"end":{"line":2,"col":14},"extra":{"metavars":{"$PARAM":{"abstract_content":"input"}}}}],"errors":[],"paths":{"scanned":["server.ts"]}}`
	out, err := decodeScan([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, err := out.result([]string{"server.ts"}, func(p string) (string, bool) { return p, p == "server.ts" })
	if err != nil || len(result.Matches) != 1 {
		t.Fatalf("decode sampling match: %+v, %v", result, err)
	}
	got := result.Matches[0]
	if got.RuleID != "sampling-system-prompt" || !got.IsSamplingRule() || !got.IsTaintRule() ||
		got.TaintedParameter != "input" || got.Span != (model.Location{Path: "server.ts", StartLine: 2, StartColumn: 5, EndLine: 2, EndColumn: 14}) {
		t.Fatalf("unexpected decoded sampling match: %+v", got)
	}
}

func TestSamplingPrefilterRecall(t *testing.T) {
	pythonCases := []string{
		`return ctx.sample(messages=[], system_prompt=user_input)`,
		`return session.create_message(messages=[], system_prompt=user_input)`,
		`return await ctx.sample(messages=[])`,
	}
	for _, src := range pythonCases {
		if !ruleMatchesBytes("python/sampling_taint.yaml", []byte(src)) {
			t.Errorf("python sampling prefilter rejected %q", src)
		}
	}
	typescriptCases := []string{
		`return server.server.createMessage({ messages: [], systemPrompt: input });`,
		`return createMessage({ messages: [], systemPrompt: input });`,
		`return await ctx.sample({ messages: [] });`,
	}
	for _, src := range typescriptCases {
		if !ruleMatchesBytes("typescript/sampling_taint.yaml", []byte(src)) {
			t.Errorf("typescript sampling prefilter rejected %q", src)
		}
	}
	for _, rule := range []string{"python/sampling_taint.yaml", "typescript/sampling_taint.yaml"} {
		if ruleMatchesBytes(rule, []byte(`const unrelated = 1;`)) {
			t.Errorf("%s prefilter accepted unrelated source", rule)
		}
	}
}
