package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestTransportFindings(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		kind                         string
		host                         *string
		hostSource                   string
		auth, dns, cors, refl, creds bool
		unknown                      bool
		want                         []string
	}{
		{"stdio ignored", "stdio", new("::"), "", false, false, true, false, true, false, nil},
		{"wildcard with auth", "sse", new("0.0.0.0"), "", true, false, false, false, false, false, nil},
		{"empty wildcard unauth", "sse", new(""), "", false, false, false, false, false, false, []string{unauthExposed}},
		{"env default wildcard unauth", "sse", new("0.0.0.0"), "env_default", false, false, false, false, false, false, []string{unauthExposed}},
		{"wildcard unauth + wildcard cors", "sse", new("::"), "", false, false, true, false, false, false, []string{unauthExposed, wildcardCORS}},
		{"specific non-loopback IP unauth", "sse", new("192.0.2.1"), "", false, false, false, false, false, false, []string{missingAuth}},
		{"loopback unauth + no dns", "streamable_http", new("127.0.0.1"), "", false, false, false, false, false, false, []string{missingAuth, dnsRebinding}},
		{"loopback auth + dns", "streamable_http", new("localhost"), "", true, true, false, false, false, false, nil},
		{"loopback unauth + dns", "streamable_http", new("localhost"), "", false, true, false, false, false, false, []string{missingAuth}},
		{"default loopback unauth + no dns", "streamable_http", nil, "", false, false, false, false, false, false, []string{missingAuth, dnsRebinding}},
		{"unresolved host unauth + cors", "streamable_http", nil, "", false, false, true, false, false, true, []string{missingAuth, wildcardCORS}},
		{"unresolved host auth + reflected cors", "streamable_http", nil, "", true, false, false, true, false, true, []string{wildcardCORS}},
		{"wildcard cors + credentials suppresses wildcard rule", "sse", new("0.0.0.0"), "", true, false, true, false, true, false, []string{corsCredentials}},
		{"reflected cors + credentials suppresses wildcard rule", "sse", new("127.0.0.1"), "", true, true, false, true, true, false, []string{corsCredentials}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loc := model.Location{Path: "app.ts", StartLine: 8}
			tr := model.TransportFact{
				TransportID:           model.TransportIDForLanguage("ts", loc.Path, tc.kind, 2),
				Kind:                  tc.kind,
				Location:              loc,
				BindHost:              tc.host,
				BindHostSource:        tc.hostSource,
				BindHostUnresolved:    tc.unknown,
				AuthDetected:          tc.auth,
				DNSRebindingProtected: tc.dns,
				WildcardCORS:          tc.cors,
				ReflectedCORS:         tc.refl,
				CredentialsCORS:       tc.creds,
			}
			for _, verify := range []bool{false, true} {
				hits := EvaluateTransports([]model.TransportFact{tr}, verify)
				if len(hits) != len(tc.want) {
					t.Fatalf("%+v: %+v", tc, hits)
				}
				for i, f := range hits {
					severity := model.Medium
					cwe := []string{"CWE-350", "CWE-346"}
					trigger := "missing_host_origin_check"
					switch tc.want[i] {
					case unauthExposed:
						severity = model.High
						cwe = []string{"CWE-306", "CWE-284"}
						trigger = "bind=" + *tc.host
						if tc.hostSource == "env_default" {
							trigger = "bind=env_default:" + *tc.host
						}
					case missingAuth:
						severity = model.Medium
						if tc.dns && !tc.unknown && tc.host != nil &&
							(*tc.host == "localhost" || *tc.host == "127.0.0.1" || *tc.host == "::1") {
							severity = model.Low
						}
						cwe = []string{"CWE-306"}
						trigger = "missing_auth"
					case wildcardCORS:
						cwe = []string{"CWE-942"}
						trigger = "cors=*"
						if !tc.cors && tc.refl {
							trigger = "cors=reflected"
						}
					case corsCredentials:
						severity = model.High
						cwe = []string{"CWE-942"}
						trigger = "cors_credentials"
					}
					if f.ID != tc.want[i] || f.Family != model.FamilyTransportSecurity || f.SurfaceID != tr.TransportID || f.ToolID != "" ||
						f.Severity != severity || !slices.Equal(f.Mappings.CWE, cwe) || f.StaticStatus != model.Suspected ||
						*f.Location != loc || (f.DynamicStatus == model.NotApplicable) != verify ||
						f.Fingerprint != model.TransportFingerprint(f.ID, loc.Path, tc.kind, trigger, 2) {
						t.Fatalf("unexpected finding %+v", f)
					}
				}
			}
		})
	}
}

func TestTransportLoopbackHostOriginDowngradeAndUnmountedHelper(t *testing.T) {
	loc := model.Location{Path: "app.ts", StartLine: 8}
	base := model.TransportFact{
		TransportID: model.TransportIDForLanguage("ts", loc.Path, "streamable_http", 1),
		Kind:        "streamable_http",
		Location:    loc,
		BindHost:    new("127.0.0.1"),
	}
	unprotected := EvaluateTransports([]model.TransportFact{base}, false)
	if len(unprotected) != 2 || unprotected[0].ID != missingAuth || unprotected[0].Severity != model.Medium {
		t.Fatalf("unguarded loopback must remain medium: %+v", unprotected)
	}
	protected := base
	protected.DNSRebindingProtected = true
	hits := EvaluateTransports([]model.TransportFact{protected}, false)
	if len(hits) != 1 || hits[0].ID != missingAuth || hits[0].Severity != model.Low {
		t.Fatalf("loopback with host/origin protection must be low: %+v", hits)
	}
	explicit := protected
	explicit.ExplicitHostOrigin = true
	hits = EvaluateTransports([]model.TransportFact{explicit}, false)
	if len(hits) != 1 || hits[0].ID != missingAuth || hits[0].Severity != model.Low {
		t.Fatalf("loopback with explicit host/origin must be low: %+v", hits)
	}
	helper := base
	helper.BindHost = nil
	helper.BindHostUnresolved = true
	helper.UnmountedHelper = true
	if hits := EvaluateTransports([]model.TransportFact{helper}, false); len(hits) != 0 {
		t.Fatalf("unmounted createMcpHandler helper must be suppressed: %+v", hits)
	}
	helper.UnmountedHelper = false
	hits = EvaluateTransports([]model.TransportFact{helper}, false)
	if len(hits) != 1 || hits[0].ID != missingAuth || hits[0].Severity != model.Medium {
		t.Fatalf("mounted unresolved helper must still report medium missing auth: %+v", hits)
	}
}

func TestTransportDNSRebindingExplicitAnchors(t *testing.T) {
	loopback := "127.0.0.1"
	wildcard := "0.0.0.0"
	nonLoopback := "192.0.2.1"
	loc := model.Location{Path: "server.py", StartLine: 4}
	for _, tc := range []struct {
		name             string
		host             *string
		unresolved       bool
		protected        bool
		explicitDisabled bool
		wildcardHosts    bool
		anchor           string
	}{
		{"loopback unprotected keeps existing anchor", &loopback, false, false, false, false, "missing_host_origin_check"},
		{"loopback protected stays clean", &loopback, false, true, false, false, ""},
		{"loopback explicit disable", &loopback, false, false, true, false, "dns_rebinding_disabled"},
		{"loopback wildcard allowed hosts", &loopback, false, false, false, true, "wildcard_allowed_hosts"},
		{"loopback both flags emit once", &loopback, false, false, true, true, "dns_rebinding_disabled"},
		{"wildcard bind explicit disable", &wildcard, false, false, true, false, "dns_rebinding_disabled"},
		{"wildcard bind wildcard allowed hosts", &wildcard, false, false, false, true, "wildcard_allowed_hosts"},
		{"authenticated wildcard bind without explicit flags stays clean", &wildcard, false, false, false, false, ""},
		{"unresolved explicit disable", nil, true, false, true, false, "dns_rebinding_disabled"},
		{"unresolved wildcard allowed hosts", nil, true, false, false, true, "wildcard_allowed_hosts"},
		{"non-loopback explicit disable", &nonLoopback, false, false, true, false, "dns_rebinding_disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := model.TransportFact{
				TransportID:                  model.TransportIDForLanguage("py", loc.Path, "streamable_http", 1),
				Kind:                         "streamable_http",
				Location:                     loc,
				BindHost:                     tc.host,
				BindHostUnresolved:           tc.unresolved,
				AuthDetected:                 true,
				DNSRebindingProtected:        tc.protected,
				DNSRebindingDisabledExplicit: tc.explicitDisabled,
				WildcardAllowedHosts:         tc.wildcardHosts,
			}
			for _, verify := range []bool{false, true} {
				hits := EvaluateTransports([]model.TransportFact{tr}, verify)
				if tc.anchor == "" {
					if len(hits) != 0 {
						t.Fatalf("expected no findings, got %+v", hits)
					}
					continue
				}
				if len(hits) != 1 {
					t.Fatalf("got %d findings, want 1: %+v", len(hits), hits)
				}
				f := hits[0]
				if f.ID != dnsRebinding || f.Family != model.FamilyTransportSecurity || f.Severity != model.Medium ||
					!slices.Equal(f.Mappings.CWE, []string{"CWE-350", "CWE-346"}) ||
					len(f.Evidence) != 1 || f.Evidence[0].Detail != tc.anchor ||
					f.Fingerprint != model.TransportFingerprint(dnsRebinding, loc.Path, tr.Kind, tc.anchor, 1) ||
					(f.DynamicStatus == model.NotApplicable) != verify {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
		})
	}
}

func TestWildcardCORSRequiresExplicitHostOrigin(t *testing.T) {
	host := "0.0.0.0"
	loc := model.Location{Path: "app.ts", StartLine: 8}
	base := model.TransportFact{
		TransportID:           model.TransportIDForLanguage("ts", loc.Path, "streamable_http", 1),
		Kind:                  "streamable_http",
		Location:              loc,
		BindHost:              &host,
		AuthDetected:          true,
		DNSRebindingProtected: true,
		WildcardCORS:          true,
	}
	if hits := EvaluateTransports([]model.TransportFact{base}, false); len(hits) != 1 || hits[0].ID != wildcardCORS {
		t.Fatalf("flag-only DNS protection suppressed wildcard CORS: %+v", hits)
	}
	explicit := base
	explicit.ExplicitHostOrigin = true
	if hits := EvaluateTransports([]model.TransportFact{explicit}, false); len(hits) != 0 {
		t.Fatalf("explicit host/origin restriction should suppress wildcard CORS: %+v", hits)
	}

	// Even with explicit host/origin + DNS rebinding protection, wildcard CORS + credentials MUST still emit.
	explicitCreds := explicit
	explicitCreds.CredentialsCORS = true
	if hits := EvaluateTransports([]model.TransportFact{explicitCreds}, false); len(hits) != 1 || hits[0].ID != corsCredentials || hits[0].Severity != model.High {
		t.Fatalf("explicit host/origin must NOT suppress TRANSPORT-CORS-CREDENTIALS: %+v", hits)
	}
}

func TestLoopbackAliasAndIPv6WildcardTransportFindings(t *testing.T) {
	for _, host := range []string{"127.0.0.2", "[::1]", "localhost.", "LOCALHOST."} {
		got := EvaluateTransports([]model.TransportFact{{Kind: "sse", TransportID: "transport:py:a.py:sse#1", BindHost: &host}}, false)
		if len(got) != 2 || got[0].ID != missingAuth || got[1].ID != dnsRebinding {
			t.Fatalf("%s: %+v", host, got)
		}
	}
	for _, host := range []string{"localhost.example", "192.0.2.1", "::2"} {
		got := EvaluateTransports([]model.TransportFact{{Kind: "sse", TransportID: "transport:py:a.py:sse#1", BindHost: &host}}, false)
		if len(got) != 1 || got[0].ID != missingAuth {
			t.Fatalf("%s: %+v", host, got)
		}
	}
	ipv6Wildcard := "[::]"
	got := EvaluateTransports([]model.TransportFact{{Kind: "sse", TransportID: "transport:py:a.py:sse#1", BindHost: &ipv6Wildcard}}, false)
	if len(got) != 1 || got[0].ID != unauthExposed || got[0].Severity != model.High {
		t.Fatalf("[::]: %+v", got)
	}
}

func TestSharedServerInstanceFindings(t *testing.T) {
	loc := model.Location{Path: "server.ts", StartLine: 20}
	host := "127.0.0.1"
	for _, tc := range []struct {
		name              string
		server, transport bool
		trigger           string
	}{
		{"server_only", true, false, "shared_server_instance"},
		{"transport_only", false, true, "shared_transport_instance"},
		{"server_and_transport", true, true, "shared_server_and_transport"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := model.TransportFact{
				TransportID:             model.TransportIDForLanguage("ts", loc.Path, "streamable_http", 1),
				Kind:                    "streamable_http",
				Location:                loc,
				BindHost:                &host,
				AuthDetected:            true,
				DNSRebindingProtected:   true,
				SharedServerInstance:    tc.server,
				SharedTransportInstance: tc.transport,
			}
			for _, verify := range []bool{false, true} {
				hits := EvaluateTransports([]model.TransportFact{tr}, verify)
				if len(hits) != 1 {
					t.Fatalf("got %d findings, want 1: %+v", len(hits), hits)
				}
				f := hits[0]
				if f.ID != sharedServerInstance || f.Family != model.FamilyTransportSecurity ||
					f.Severity != model.High || !slices.Equal(f.Mappings.CWE, []string{"CWE-362", "CWE-200"}) ||
					!slices.Equal(f.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
					f.NormativeLevel != model.NormativeMUST || f.SurfaceID != tr.TransportID ||
					f.Location == nil || *f.Location != loc || len(f.Evidence) != 1 ||
					f.Evidence[0].Detail != tc.trigger ||
					f.Fingerprint != model.TransportFingerprint(sharedServerInstance, loc.Path, tr.Kind, tc.trigger, 1) ||
					(f.DynamicStatus == model.NotApplicable) != verify {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
		})
	}
	// Stdio transports remain exempt from transport reuse evaluation.
	stdio := model.TransportFact{TransportID: "transport:ts:index.ts:stdio#1", Kind: "stdio", SharedServerInstance: true}
	if hits := EvaluateTransports([]model.TransportFact{stdio}, false); len(hits) != 0 {
		t.Fatalf("stdio transport must not emit shared finding: %+v", hits)
	}
}

func TestEvaluateOAuthScopeAndFindings(t *testing.T) {
	loc := model.Location{Path: "src/auth.ts", StartLine: 12, StartColumn: 3, EndLine: 12, EndColumn: 20}
	issues := []model.OAuthIssue{
		{Lang: model.LangTypeScript, RuleID: oauthOpenRedirect, Trigger: "oauth_open_redirect", Location: loc, Detail: "wildcard", Excerpt: "*"},
		{Lang: model.LangTypeScript, RuleID: oauthInsecureConfig, Trigger: "oauth_http_endpoint", Location: loc, Detail: "http", Excerpt: "http://auth.example.com"},
		{Lang: model.LangTypeScript, RuleID: oauthInsecureConfig, Trigger: "oauth_weak_pkce", Location: loc, Detail: "plain", Excerpt: "plain"},
	}
	matches := []opengrep.SinkMatch{
		{RuleID: "oauth-open-redirect", Span: model.Location{Path: "src/auth.ts", StartLine: 20, StartColumn: 5, EndLine: 20, EndColumn: 25}},
		{RuleID: "oauth-token-passthrough", Span: model.Location{Path: "src/auth.ts", StartLine: 30, StartColumn: 5, EndLine: 30, EndColumn: 25}},
		// Duplicate match on same span should compact cleanly.
		{RuleID: "oauth-token-passthrough", Span: model.Location{Path: "src/auth.ts", StartLine: 30, StartColumn: 5, EndLine: 30, EndColumn: 25}},
	}

	t.Run("suppressed outside HTTP/SSE or OAuth MCP scope", func(t *testing.T) {
		stdioOnly := []model.TransportFact{{Kind: "stdio", TransportID: "transport:ts:src/index.ts:stdio#1"}}
		if got := EvaluateOAuth(stdioOnly, false, issues, matches, false); len(got) != 0 {
			t.Fatalf("expected 0 findings outside OAuth/HTTP scope, got %+v", got)
		}
	})

	t.Run("emitted when oauthScopeDetected or HTTP transport present", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			transports []model.TransportFact
			scope      bool
			verify     bool
		}{
			{"oauthScope static", nil, true, false},
			{"oauthScope verify", nil, true, true},
			{"http transport scope", []model.TransportFact{{Kind: "streamable_http", TransportID: "transport:ts:src/index.ts:streamable_http#1"}}, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := EvaluateOAuth(tc.transports, tc.scope, issues, matches, tc.verify)
				if len(got) != 5 {
					t.Fatalf("got %d findings, want 5: %+v", len(got), got)
				}
				wantFPs := map[string]string{
					model.OAuthFingerprint(oauthInsecureConfig, "src/auth.ts", "oauth_http_endpoint", 1):       oauthInsecureConfig,
					model.OAuthFingerprint(oauthInsecureConfig, "src/auth.ts", "oauth_weak_pkce", 1):           oauthInsecureConfig,
					model.OAuthFingerprint(oauthOpenRedirect, "src/auth.ts", "oauth_open_redirect", 1):         oauthOpenRedirect,
					model.OAuthFingerprint(oauthOpenRedirect, "src/auth.ts", "oauth_open_redirect", 2):         oauthOpenRedirect,
					model.OAuthFingerprint(oauthTokenPassthrough, "src/auth.ts", "oauth_token_passthrough", 1): oauthTokenPassthrough,
				}
				seenFPs := make(map[string]bool, len(got))
				for _, f := range got {
					meta, ok := FindingMetadata(f.ID)
					if !ok || f.Family != model.FamilyTransportSecurity || f.Severity != meta.Severity ||
						f.StaticStatus != model.Suspected || f.ToolID != "" ||
						!strings.HasPrefix(f.SurfaceID, "transport:ts:src/auth.ts:oauth#") || len(f.Evidence) == 0 ||
						len(f.Mappings.CWE) == 0 {
						t.Fatalf("unexpected finding metadata: %+v", f)
					}
					wantDyn := model.NotRun
					if tc.verify {
						wantDyn = model.NotApplicable
					}
					if f.DynamicStatus != wantDyn {
						t.Fatalf("DynamicStatus = %q, want %q: %+v", f.DynamicStatus, wantDyn, f)
					}
					if wantID, ok := wantFPs[f.Fingerprint]; !ok || wantID != f.ID {
						t.Fatalf("unexpected fingerprint %q for %s: %+v", f.Fingerprint, f.ID, f)
					}
					seenFPs[f.Fingerprint] = true
				}
				if len(seenFPs) != len(wantFPs) {
					t.Fatalf("seen fingerprints %d, want %d", len(seenFPs), len(wantFPs))
				}
			})
		}
	})
}
