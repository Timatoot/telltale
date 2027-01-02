package rules

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

func TestEvaluateOAuthCallChainTraceAndLanguageScope(t *testing.T) {
	http := []model.TransportFact{{Kind: "streamable_http", TransportID: "transport:py:server.py:streamable_http#1"}}
	sameLoc := model.Location{Path: "auth.ts", StartLine: 10, EndLine: 10, StartColumn: 1, EndColumn: 10}
	crossTrace := []model.Location{{Path: "caller.ts", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 5}}
	match := opengrep.SinkMatch{
		RuleID: "oauth-open-redirect", Span: sameLoc, TaintedParameter: "redirect_uri",
		TaintTrace: crossTrace,
	}
	got := EvaluateOAuth(http, false, nil, []opengrep.SinkMatch{match}, false)
	if len(got) != 1 {
		t.Fatalf("oauth match finding = %+v", got)
	}
	chainSeen := false
	for _, ev := range got[0].Evidence {
		if ev.Detail == "call_chain" && strings.Contains(ev.RedactedExcerpt, "caller.ts:2:1 -> auth.ts:10:1") {
			chainSeen = true
		}
	}
	if !chainSeen {
		t.Fatalf("cross-file oauth trace missing: %+v", got[0].Evidence)
	}

	samePathTrace := []model.Location{{Path: "auth.ts", StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 5}}
	sameTraceMatch := match
	sameTraceMatch.TaintTrace = samePathTrace
	got = EvaluateOAuth(http, false, nil, []opengrep.SinkMatch{sameTraceMatch}, false)
	if len(got) != 1 {
		t.Fatalf("same-file oauth match = %+v", got)
	}
	for _, ev := range got[0].Evidence {
		if ev.Detail == "call_chain" {
			t.Fatalf("same-file trace should not add call_chain evidence: %+v", got[0].Evidence)
		}
	}

	issueLoc := model.Location{Path: "auth.ts", StartLine: 5, StartColumn: 1, EndLine: 5, EndColumn: 8}
	explicitIssue := model.OAuthIssue{
		Lang: model.LangPython, RuleID: oauthOpenRedirect, Trigger: "oauth_open_redirect",
		Location: issueLoc, Detail: "d", Excerpt: "e",
	}
	got = EvaluateOAuth(http, false, []model.OAuthIssue{explicitIssue}, nil, false)
	if len(got) != 1 || got[0].SurfaceID != model.TransportIDForLanguage(model.LangPython, issueLoc.Path, "oauth", 1) {
		t.Fatalf("explicit issue lang overwritten: %+v", got)
	}
	fallbackIssue := explicitIssue
	fallbackIssue.Lang = ""
	fallbackIssue.Location = model.Location{Path: "auth.py", StartLine: 5, StartColumn: 1, EndLine: 5, EndColumn: 8}
	got = EvaluateOAuth(http, false, []model.OAuthIssue{fallbackIssue}, nil, false)
	if len(got) != 1 || got[0].SurfaceID != model.TransportIDForLanguage(model.LangPython, "auth.py", "oauth", 1) {
		t.Fatalf("issue lang fallback failed: %+v", got)
	}
}

func TestScalarTypeParserBoundaries(t *testing.T) {
	exactMax := strings.Repeat(" ", maxScalarTypeBytes-3) + "int"
	if len(exactMax) != maxScalarTypeBytes || !isScalarNonStringType(exactMax) {
		t.Fatalf("exact max scalar type rejected (len=%d)", len(exactMax))
	}
	if isScalarNonStringType("Annotated[int, Field(") {
		t.Fatal("unterminated Annotated parsed as scalar")
	}
	nested := "int"
	for range 10 {
		nested = "Union[int, " + nested + "]"
	}
	if isScalarNonStringType(nested) {
		t.Fatalf("over-depth Union accepted: %s", nested)
	}
}

func TestAdaptPkgFindingPathEvidenceAndLineAnchorEdges(t *testing.T) {
	loc := model.Location{Path: "server.ts", StartLine: 7, EndLine: 7, StartColumn: 1, EndColumn: 5}
	finding := linttypes.Finding{RuleID: "SCHEMA-REMOTE-REF", Surface: "tool", FieldPath: "/$ref"}
	got := AdaptPkgFinding(finding, PkgAdaptOptions{Location: &loc})
	wantFP := model.Fingerprint("SCHEMA-REMOTE-REF", "server.ts", "tool", "/$ref")
	if got.Fingerprint != wantFP {
		t.Fatalf("location path not used when Path empty: got %q want %q", got.Fingerprint, wantFP)
	}
	got = AdaptPkgFinding(finding, PkgAdaptOptions{Path: "source.ts", Location: &loc})
	wantFP = model.Fingerprint("SCHEMA-REMOTE-REF", "source.ts", "tool", "/$ref")
	if got.Fingerprint != wantFP {
		t.Fatalf("explicit Path overwritten by location: got %q want %q", got.Fingerprint, wantFP)
	}

	excerptOnly := linttypes.Finding{RuleID: "CUSTOM-RULE", Surface: "s", Excerpt: "snippet"}
	got = AdaptPkgFinding(excerptOnly, PkgAdaptOptions{Path: "a.py"})
	if len(got.Evidence) != 1 || got.Evidence[0].RedactedExcerpt != "snippet" {
		t.Fatalf("excerpt-only evidence = %+v", got.Evidence)
	}
	noEvidence := linttypes.Finding{RuleID: "CUSTOM-RULE", Surface: "s"}
	got = AdaptPkgFinding(noEvidence, PkgAdaptOptions{Path: "a.py"})
	if len(got.Evidence) != 0 {
		t.Fatalf("empty finding synthesized evidence: %+v", got.Evidence)
	}

	lineZero := linttypes.Finding{RuleID: "CUSTOM-RULE", Surface: "s", Line: 0}
	got = AdaptPkgFinding(lineZero, PkgAdaptOptions{Path: "a.py"})
	wantFP = model.Fingerprint("CUSTOM-RULE", "a.py", "s", "")
	if got.Fingerprint != wantFP {
		t.Fatalf("line-zero anchor = %q, want %q", got.Fingerprint, wantFP)
	}
	if len(got.Mappings.CWE) != 0 || got.Mappings.CWE == nil {
		t.Fatalf("non-catalog CWE = %#v", got.Mappings.CWE)
	}
}
