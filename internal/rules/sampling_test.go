package rules

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSamplingAndConsentCookieCatalogMetadata(t *testing.T) {
	cases := []struct {
		id        string
		severity  model.Severity
		family    model.Family
		cwe       []string
		owasp     []string
		normative model.NormativeLevel
	}{
		{oauthConsentCookie, model.Medium, model.FamilyTransportSecurity, []string{"CWE-614", "CWE-1004"}, []string{"MCP07"}, model.NormativeSHOULD},
		{samplingOvershare, model.High, model.FamilySamplingSecurity, []string{"CWE-200"}, []string{"MCP01", "MCP03"}, model.NormativeSHOULD},
		{samplingThisServer, model.Low, model.FamilySamplingSecurity, []string{"CWE-200"}, []string{"MCP01"}, model.NormativeSHOULD},
		{samplingPromptTaint, model.High, model.FamilySamplingSecurity, []string{"CWE-74", "CWE-77"}, []string{"MCP03"}, model.NormativeMUST},
		{samplingUnboundedLoop, model.Medium, model.FamilySamplingSecurity, []string{"CWE-835", "CWE-400"}, []string{"MCP05"}, model.NormativeSHOULD},
	}
	for _, tc := range cases {
		meta, ok := FindingMetadata(tc.id)
		if !ok || meta.ID != tc.id || meta.Severity != tc.severity || meta.Family != tc.family ||
			!slices.Equal(meta.Mappings.CWE, tc.cwe) || !slices.Equal(meta.Mappings.OWASP, tc.owasp) ||
			meta.NormativeLevel != tc.normative || meta.Title == "" || meta.Summary == "" || meta.Remediation == "" {
			t.Fatalf("metadata %s = %+v (ok=%t)", tc.id, meta, ok)
		}
		meta.Mappings.CWE[0] = "CWE-000"
		again, _ := FindingMetadata(tc.id)
		if !slices.Equal(again.Mappings.CWE, tc.cwe) {
			t.Fatalf("%s: FindingMetadata leaked mutable CWE slice", tc.id)
		}
	}
}

func TestEvaluateSamplingIssuesAndTaintMapping(t *testing.T) {
	locOvershare := model.Location{Path: "server.py", StartLine: 10, StartColumn: 5, EndLine: 10, EndColumn: 60}
	locThis := model.Location{Path: "server.py", StartLine: 20, StartColumn: 5, EndLine: 20, EndColumn: 50}
	locLoop := model.Location{Path: "server.py", StartLine: 30, StartColumn: 1, EndLine: 34, EndColumn: 10}
	locTaint := model.Location{Path: "server.ts", StartLine: 7, StartColumn: 9, EndLine: 7, EndColumn: 40}
	issues := []model.SamplingIssue{
		{Lang: model.LangPython, RuleID: samplingOvershare, Trigger: "sampling_context_all_servers", Location: locOvershare, Detail: "all servers", Excerpt: `include_context="allServers"`},
		{Lang: model.LangPython, RuleID: samplingThisServer, Trigger: "sampling_context_this_server", Location: locThis, Detail: "this server", Excerpt: `include_context="thisServer"`},
		{Lang: model.LangPython, RuleID: samplingUnboundedLoop, Trigger: "unbounded_sampling_loop", Location: locLoop, Detail: "unbounded loop", Excerpt: "while"},
		{Lang: model.LangPython, RuleID: "UNKNOWN-SAMPLING-RULE", Trigger: "ignored", Location: locLoop},
	}
	matches := []opengrep.SinkMatch{{
		RuleID:           "sampling-system-prompt",
		Span:             locTaint,
		TaintedParameter: "args.input",
		TaintTrace:       []model.Location{locTaint},
	}}
	for _, verify := range []bool{false, true} {
		got := EvaluateSamplingIssues(issues, matches, verify)
		if len(got) != 4 {
			t.Fatalf("verify=%t: got %d findings, want 4: %+v", verify, len(got), got)
		}
		byID := make(map[string]model.Finding, len(got))
		for _, f := range got {
			byID[f.ID] = f
			wantDynamic := model.NotRun
			if verify {
				wantDynamic = model.NotApplicable
			}
			if f.Origin != model.OriginStatic || f.DynamicStatus != wantDynamic || f.Family == "" || f.ToolID != "" {
				t.Fatalf("verify=%t: unexpected finding %+v", verify, f)
			}
		}
		if f := byID[samplingOvershare]; f.Severity != model.High || f.Family != model.FamilySamplingSecurity ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-200"}) || !slices.Equal(f.Mappings.OWASP, []string{"MCP01", "MCP03"}) ||
			f.NormativeLevel != model.NormativeSHOULD || f.SurfaceID != model.SamplingIDForLanguage("python", "server.py", 1) ||
			f.Fingerprint != model.SamplingFingerprint(samplingOvershare, "server.py", "sampling_context_all_servers", 1) {
			t.Fatalf("unexpected overshare finding: %+v", f)
		}
		if f := byID[samplingThisServer]; f.Severity != model.Low || f.NormativeLevel != model.NormativeSHOULD ||
			f.SurfaceID != model.SamplingIDForLanguage("python", "server.py", 2) ||
			f.Fingerprint != model.SamplingFingerprint(samplingThisServer, "server.py", "sampling_context_this_server", 1) {
			t.Fatalf("unexpected thisServer finding: %+v", f)
		}
		if f := byID[samplingUnboundedLoop]; f.Severity != model.Medium || f.NormativeLevel != model.NormativeSHOULD ||
			f.SurfaceID != model.SamplingIDForLanguage("python", "server.py", 3) ||
			f.Fingerprint != model.SamplingFingerprint(samplingUnboundedLoop, "server.py", "unbounded_sampling_loop", 1) {
			t.Fatalf("unexpected unbounded loop finding: %+v", f)
		}
		if f := byID[samplingPromptTaint]; f.Severity != model.High || f.Family != model.FamilySamplingSecurity ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-74", "CWE-77"}) || !slices.Equal(f.Mappings.OWASP, []string{"MCP03"}) ||
			f.NormativeLevel != model.NormativeMUST || f.SurfaceID != model.SamplingIDForLanguage("typescript", "server.ts", 1) ||
			f.Fingerprint != model.SamplingFingerprint(samplingPromptTaint, "server.ts", "sampling_system_prompt_taint", 1) ||
			len(f.Evidence) == 0 || f.Evidence[0].Source != model.SourceOpengrep || f.Evidence[0].RedactedExcerpt != "args.input" {
			t.Fatalf("unexpected system prompt taint finding: %+v", f)
		}
	}

	reversedIssues := slices.Clone(issues)
	slices.Reverse(reversedIssues)
	reversedMatches := slices.Clone(matches)
	slices.Reverse(reversedMatches)
	for _, verify := range []bool{false, true} {
		first := EvaluateSamplingIssues(issues, matches, verify)
		second := EvaluateSampling(issues, matches, verify)
		third := EvaluateSamplingIssues(reversedIssues, reversedMatches, verify)
		if !reflect.DeepEqual(first, second) || !reflect.DeepEqual(first, third) {
			t.Fatalf("verify=%t: evaluation is not deterministic across aliases or input order", verify)
		}
	}
}

func TestEvaluateSamplingSurfaceOverrideAndCallChain(t *testing.T) {
	loc := model.Location{Path: "handler.py", StartLine: 4, StartColumn: 8, EndLine: 4, EndColumn: 20}
	issue := model.SamplingIssue{
		Lang:      model.LangPython,
		RuleID:    samplingOvershare,
		Trigger:   "sampling_context_all_servers",
		Location:  loc,
		SurfaceID: "py:handler.py:share_context",
		Detail:    "all servers",
		Excerpt:   `include_context="allServers"`,
	}
	got := EvaluateSamplingIssues([]model.SamplingIssue{issue}, nil, false)
	if len(got) != 1 || got[0].SurfaceID != issue.SurfaceID {
		t.Fatalf("surface override not preserved: %+v", got)
	}
	remote := model.Location{Path: "tools.py", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 15}
	match := opengrep.SinkMatch{
		RuleID:           "sampling-system-prompt",
		Span:             loc,
		TaintedParameter: "user_text",
		TaintTrace:       []model.Location{remote},
	}
	got = EvaluateSamplingIssues(nil, []opengrep.SinkMatch{match}, false)
	if len(got) != 1 || len(got[0].Evidence) != 2 || got[0].Evidence[1].Detail != "call_chain" ||
		got[0].Evidence[1].RedactedExcerpt != "tools.py:2:1 -> handler.py:4:8" {
		t.Fatalf("cross-file sampling taint trace not preserved: %+v", got)
	}
}

func TestEvaluateOAuthConsentCookieIssueGuardAndVerify(t *testing.T) {
	loc := model.Location{Path: "auth.py", StartLine: 12, StartColumn: 5, EndLine: 12, EndColumn: 70}
	issue := model.OAuthIssue{
		Lang:               model.LangPython,
		RuleID:             oauthConsentCookie,
		Trigger:            "oauth_consent_cookie_weak",
		Location:           loc,
		Detail:             "missing Secure",
		Excerpt:            "consent_state",
		RequiresOAuthScope: true,
	}
	stdio := []model.TransportFact{{Kind: "stdio", TransportID: "transport:py:auth.py:stdio#1"}}
	if got := EvaluateOAuth(stdio, false, []model.OAuthIssue{issue}, nil, false); len(got) != 0 {
		t.Fatalf("consent cookie finding must respect OAuth scope guard: %+v", got)
	}
	if got := EvaluateTransportAuthIssues(stdio, []model.OAuthIssue{issue}, false); len(got) != 0 {
		t.Fatalf("OAuth-scoped cookie issue must not leak into transport auth issues: %+v", got)
	}
	http := []model.TransportFact{{Kind: "streamable_http", TransportID: "transport:py:auth.py:streamable_http#1"}}
	for _, verify := range []bool{false, true} {
		got := EvaluateOAuth(http, false, []model.OAuthIssue{issue}, nil, verify)
		if len(got) != 1 {
			t.Fatalf("verify=%t: got %d findings, want 1: %+v", verify, len(got), got)
		}
		f := got[0]
		wantDynamic := model.NotRun
		if verify {
			wantDynamic = model.NotApplicable
		}
		if f.ID != oauthConsentCookie || f.Severity != model.Medium || f.Family != model.FamilyTransportSecurity ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-614", "CWE-1004"}) ||
			!slices.Equal(f.Mappings.OWASP, []string{"MCP07"}) ||
			f.NormativeLevel != model.NormativeSHOULD || f.SurfaceID != "transport:py:auth.py:oauth#1" ||
			f.Fingerprint != model.OAuthFingerprint(oauthConsentCookie, loc.Path, "oauth_consent_cookie_weak", 1) ||
			f.DynamicStatus != wantDynamic || f.Location == nil || *f.Location != loc {
			t.Fatalf("unexpected consent cookie finding: %+v", f)
		}
	}
}
