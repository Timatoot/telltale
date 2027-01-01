package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestStaticAuthRuleCatalogMetadata(t *testing.T) {
	cases := []struct {
		id        string
		severity  model.Severity
		cwe       []string
		owasp     []string
		normative model.NormativeLevel
	}{
		{oauthMissingAudience, model.High, []string{"CWE-346", "CWE-287"}, []string{"MCP07"}, model.NormativeMUST},
		{oauthQueryToken, model.Medium, []string{"CWE-598"}, []string{"MCP01", "MCP07"}, model.NormativeMUST},
		{authFailOpenSecret, model.High, []string{"CWE-306", "CWE-636"}, []string{"MCP07"}, model.NormativeMUST},
	}
	for _, tc := range cases {
		meta, ok := FindingMetadata(tc.id)
		if !ok || meta.Severity != tc.severity || meta.Family != model.FamilyTransportSecurity ||
			!slices.Equal(meta.Mappings.CWE, tc.cwe) || !slices.Equal(meta.Mappings.OWASP, tc.owasp) ||
			meta.NormativeLevel != tc.normative || meta.Title == "" || meta.Summary == "" || meta.Remediation == "" {
			t.Fatalf("metadata %s = %+v (ok=%t)", tc.id, meta, ok)
		}
	}
}

func TestEvaluateOAuthMissingAudienceScopeGuard(t *testing.T) {
	loc := model.Location{Path: "auth.py", StartLine: 4, StartColumn: 5, EndLine: 4, EndColumn: 20}
	issue := model.OAuthIssue{
		Lang:               model.LangPython,
		RuleID:             oauthMissingAudience,
		Trigger:            "oauth_missing_audience",
		Location:           loc,
		Detail:             "jwt.decode omits audience",
		Excerpt:            "jwt.decode",
		RequiresOAuthScope: true,
	}
	stdio := []model.TransportFact{{Kind: "stdio", TransportID: "transport:py:auth.py:stdio#1"}}
	if got := EvaluateOAuth(stdio, false, []model.OAuthIssue{issue}, nil, false); len(got) != 0 {
		t.Fatalf("missing audience must respect the OAuth scope guard: %+v", got)
	}
	http := []model.TransportFact{{Kind: "streamable_http", TransportID: "transport:py:auth.py:streamable_http#1"}}
	for _, verify := range []bool{false, true} {
		got := EvaluateOAuth(http, false, []model.OAuthIssue{issue}, nil, verify)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(got), got)
		}
		f := got[0]
		wantDyn := model.NotRun
		if verify {
			wantDyn = model.NotApplicable
		}
		if f.ID != oauthMissingAudience || f.Severity != model.High || f.Family != model.FamilyTransportSecurity ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-346", "CWE-287"}) ||
			!slices.Equal(f.Mappings.OWASP, []string{"MCP07"}) || f.NormativeLevel != model.NormativeMUST ||
			f.SurfaceID != "transport:py:auth.py:oauth#1" ||
			f.Fingerprint != model.OAuthFingerprint(oauthMissingAudience, loc.Path, "oauth_missing_audience", 1) ||
			f.DynamicStatus != wantDyn || *f.Location != loc {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestEvaluateTransportAuthIssuesAcrossHTTPTransports(t *testing.T) {
	locA := model.Location{Path: "server.py", StartLine: 10, StartColumn: 5, EndLine: 10, EndColumn: 40}
	locB := model.Location{Path: "server.py", StartLine: 20, StartColumn: 9, EndLine: 20, EndColumn: 30}
	issues := []model.OAuthIssue{
		{Lang: model.LangPython, RuleID: oauthQueryToken, Trigger: "oauth_query_token", Location: locA, Detail: "query", Excerpt: "token"},
		{Lang: model.LangPython, RuleID: authFailOpenSecret, Trigger: "auth_fail_open_secret", Location: locB, Detail: "fail open", Excerpt: "secret"},
		{Lang: model.LangPython, RuleID: oauthMissingAudience, Trigger: "oauth_missing_audience", Location: locA, Detail: "aud", Excerpt: "jwt", RequiresOAuthScope: true},
	}
	if got := EvaluateTransportAuthIssues(nil, issues, false); len(got) != 0 {
		t.Fatalf("no HTTP transport must suppress transport auth issues: %+v", got)
	}
	stdio := []model.TransportFact{{Kind: "stdio", TransportID: "transport:py:server.py:stdio#1"}}
	if got := EvaluateTransportAuthIssues(stdio, issues, false); len(got) != 0 {
		t.Fatalf("stdio-only must suppress transport auth issues: %+v", got)
	}
	for _, kind := range []string{"sse", "streamable_http"} {
		transports := []model.TransportFact{{Kind: kind, TransportID: "transport:py:server.py:" + kind + "#1"}}
		for _, verify := range []bool{false, true} {
			got := EvaluateTransportAuthIssues(transports, issues, verify)
			if len(got) != 2 {
				t.Fatalf("%s verify=%t: got %d findings, want 2: %+v", kind, verify, len(got), got)
			}
			byID := make(map[string]model.Finding)
			for _, f := range got {
				byID[f.ID] = f
				wantDyn := model.NotRun
				if verify {
					wantDyn = model.NotApplicable
				}
				if f.DynamicStatus != wantDyn || f.Family != model.FamilyTransportSecurity {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
			q, ok := byID[oauthQueryToken]
			if !ok || q.Severity != model.Medium || !slices.Equal(q.Mappings.CWE, []string{"CWE-598"}) ||
				!slices.Equal(q.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
				q.Fingerprint != model.OAuthFingerprint(oauthQueryToken, locA.Path, "oauth_query_token", 1) {
				t.Fatalf("unexpected query token finding: %+v", q)
			}
			f, ok := byID[authFailOpenSecret]
			if !ok || f.Severity != model.High || !slices.Equal(f.Mappings.CWE, []string{"CWE-306", "CWE-636"}) ||
				!slices.Equal(f.Mappings.OWASP, []string{"MCP07"}) ||
				f.Fingerprint != model.OAuthFingerprint(authFailOpenSecret, locB.Path, "auth_fail_open_secret", 1) {
				t.Fatalf("unexpected fail-open finding: %+v", f)
			}
			if _, ok := byID[oauthMissingAudience]; ok {
				t.Fatalf("OAuth-scoped issue must not be emitted by EvaluateTransportAuthIssues: %+v", got)
			}
		}
	}
}
