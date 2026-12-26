package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

func extractWIFRepo(t *testing.T, files map[string]string) extract.Result {
	t.Helper()
	repo := t.TempDir()
	for path, content := range files {
		dest := filepath.Join(repo, path)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(dest, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Errorf("close snapshot: %v", err)
		}
	})
	extracted, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(extracted.ParseErrors) != 0 {
		t.Fatalf("parse errors: %+v", extracted.ParseErrors)
	}
	return extracted
}

func TestWIFStaticSecretAndSPIFFEExtractionPositive(t *testing.T) {
	extracted := extractWIFRepo(t, map[string]string{
		"server.py": `from mcp.server.auth.settings import AuthSettings
import os

oidc_config = {
    "issuer_url": "https://auth.example.test",
    "client_secret": "python-hardcoded-client-secret-value",
    "workload_secret": "python-hardcoded-workload-secret-value",
    "private_key": "-----BEGIN PRIVATE KEY-----python-hardcoded-key",
    "spiffe_id": "SPIFFE://Prod.Example.org/workload",
    "spiffe_uri": "spiffe://prod.example.org/ns//mcp",
}

auth = AuthSettings(
    issuer_url="https://auth.example.test",
    token_endpoint="https://auth.example.test/token",
    client_secret="python-authsettings-hardcoded-secret",
)
`,
		"config.ts": `import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const wifConfig = {
  issuerUrl: "https://auth.example.test",
  clientSecret: "ts-hardcoded-client-secret-value",
  workloadSecret: "ts-hardcoded-workload-secret-value",
  privateKey: "ts-hardcoded-private-key-value",
  spiffeId: "spiffe://prod.example.org/ns/mcp/../sa",
};
`,
	})
	if !extracted.OAuthScopeDetected {
		t.Fatal("expected OAuth/WIF scope detected")
	}
	findings := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)

	var secrets, spiffe []model.Finding
	for _, finding := range findings {
		switch finding.ID {
		case wifStaticSecret:
			secrets = append(secrets, finding)
		case wifSPIFFEInvalid:
			spiffe = append(spiffe, finding)
		}
	}
	if len(secrets) != 7 {
		t.Fatalf("static secret findings = %d, want 7: %+v", len(secrets), findings)
	}
	if len(spiffe) != 3 {
		t.Fatalf("SPIFFE findings = %d, want 3: %+v", len(spiffe), findings)
	}
	for _, finding := range secrets {
		if finding.Severity != model.High || finding.Family != model.FamilyTransportSecurity ||
			finding.Mappings.CheckID != "AUTH-08" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-798"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1933"}) ||
			finding.NormativeLevel != model.NormativeSHOULD ||
			finding.Origin != model.OriginStatic || finding.StaticStatus != model.Suspected ||
			len(finding.Evidence) == 0 || finding.Location == nil ||
			finding.Fingerprint == "" {
			t.Fatalf("unexpected static WIF secret finding: %+v", finding)
		}
		for _, leaked := range []string{
			"python-hardcoded-client-secret-value",
			"python-hardcoded-workload-secret-value",
			"python-hardcoded-key",
			"python-authsettings-hardcoded-secret",
			"ts-hardcoded-client-secret-value",
			"ts-hardcoded-workload-secret-value",
			"ts-hardcoded-private-key-value",
		} {
			if strings.Contains(finding.Evidence[0].RedactedExcerpt, leaked) {
				t.Fatalf("static WIF finding leaked literal secret %q: %+v", leaked, finding)
			}
		}
	}
	for _, finding := range spiffe {
		if finding.Severity != model.Medium || finding.Family != model.FamilyAuthSecurity ||
			finding.Mappings.CheckID != "AUTH-08" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-287"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1933"}) ||
			finding.NormativeLevel != model.NormativeMUST {
			t.Fatalf("unexpected static SPIFFE finding: %+v", finding)
		}
	}

	// Deterministic output across repeated evaluation.
	again := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)
	if len(again) != len(findings) {
		t.Fatalf("repeat evaluation changed count: %d != %d", len(again), len(findings))
	}
	for i := range findings {
		if findings[i].Fingerprint != again[i].Fingerprint || findings[i].ID != again[i].ID {
			t.Fatalf("repeat evaluation changed finding %d: %+v vs %+v", i, findings[i], again[i])
		}
	}
}

func TestWIFStaticSecretAndSPIFFEExtractionBenign(t *testing.T) {
	extracted := extractWIFRepo(t, map[string]string{
		"server.py": `from mcp.server.auth.settings import AuthSettings
import os

oauth_config = {
    "issuer_url": "https://auth.example.test",
    "client_secret": os.environ["CLIENT_SECRET"],
    "workload_secret": os.environ.get("WORKLOAD_SECRET"),
    "private_key": os.getenv("PRIVATE_KEY"),
    "spiffe_id": "spiffe://prod.example.org/ns/mcp/sa/server",
}
placeholders = {
    "client_secret": "test",
    "workload_secret": "changeme",
    "private_key": "<secret>",
    "spiffe_uri": "spiffe://prod.example.org/ns/mcp/sa/other",
}
empty = {
    "client_secret": "",
    "workload_secret": "",
    "private_key": "",
}
env_fallback = AuthSettings(
    issuer_url="https://auth.example.test",
    client_secret=os.getenv("CLIENT_SECRET", ""),
    workload_secret=os.environ.get("WORKLOAD_SECRET"),
)
`,
		"config.ts": `import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

const wifConfig = {
  issuerUrl: "https://auth.example.test",
  clientSecret: process.env.CLIENT_SECRET,
  workloadSecret: process.env["WORKLOAD_SECRET"],
  privateKey: process.env.PRIVATE_KEY ?? "",
  spiffeId: "spiffe://prod.example.org/ns/mcp/sa/server",
};
const placeholders = {
  clientSecret: "test",
  workloadSecret: "changeme",
  privateKey: "<secret>",
  spiffeUri: "spiffe://prod.example.org/ns/mcp/sa/other",
};
const empty = { clientSecret: "", workloadSecret: "", privateKey: "" };
`,
	})
	findings := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)
	if len(findings) != 0 {
		t.Fatalf("benign WIF/SPIFFE findings = %+v, want none", findings)
	}
}

func TestWIFStaticSecretScopeGuardAndTestPaths(t *testing.T) {
	t.Run("client_secret literal without OAuth/WIF/MCP context is ignored", func(t *testing.T) {
		extracted := extractWIFRepo(t, map[string]string{
			"plain.py": `CONFIG = {"client_secret": "plain-hardcoded-secret"}`,
			"plain.ts": `export const config = { clientSecret: "plain-hardcoded-secret" };`,
		})
		if extracted.OAuthScopeDetected {
			t.Fatal("plain files unexpectedly detected OAuth/WIF scope")
		}
		findings := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)
		if len(findings) != 0 {
			t.Fatalf("out-of-scope findings = %+v, want none", findings)
		}
	})

	t.Run("test fixture paths do not emit production secret findings", func(t *testing.T) {
		extracted := extractWIFRepo(t, map[string]string{
			"src/tests/unit/auth/client.test.ts": `import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
const cfg = { issuerUrl: "https://auth.example.test", clientSecret: "fixture-hardcoded-secret", spiffeId: "spiffe://prod.example.org/ns/mcp/sa/server" };
`,
		})
		findings := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)
		if len(findings) != 0 {
			t.Fatalf("test path findings = %+v, want none", findings)
		}
	})

	t.Run("unrelated client_secret and private_key and wifi config stay clean in OAuth/HTTP repo", func(t *testing.T) {
		extracted := extractWIFRepo(t, map[string]string{
			"server.py": `from mcp.server.fastmcp import FastMCP
from mcp.server.auth.settings import AuthSettings
import os

mcp = FastMCP("demo")
auth = AuthSettings(
    issuer_url="https://auth.example.test",
    token_endpoint="https://auth.example.test/token",
    client_secret=os.getenv("CLIENT_SECRET", ""),
)
tls = {"private_key": "/etc/ssl/key.pem"}
stripe = {"client_secret": "sk_live_unrelated_non_oauth"}
wifi = {"wifi_ssid": "corp", "client_secret": "wifi-key-123"}
standalone_secret = "not-oauth-wif"
client_secret = "standalone-non-oauth-secret"
private_key = "standalone-non-oauth-key"
workload_secret = "python-workload-context-secret"
app = mcp.streamable_http_app()
`,
			"config.ts": `import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const oauth = {
  issuerUrl: "https://auth.example.test",
  clientSecret: process.env.CLIENT_SECRET,
};
export const tls = { privateKey: "/etc/ssl/key.pem" };
export const stripe = { clientSecret: "sk_live_unrelated_ts" };
export const wifiConfig = { wifiSsid: "corp", clientSecret: "wifi-ts-123" };
export const clientSecret = "standalone-ts-client-secret";
export const workloadSecret = "ts-workload-context-secret";
`,
		})
		findings := EvaluateOAuth(extracted.Transports, extracted.OAuthScopeDetected, extracted.OAuthConfigIssues, nil, false)
		var secrets []model.Finding
		for _, finding := range findings {
			if finding.ID == wifStaticSecret {
				secrets = append(secrets, finding)
			}
		}
		if len(secrets) != 2 {
			t.Fatalf("expected only 2 workload_secret findings, got %d: %+v", len(secrets), findings)
		}
		for _, finding := range secrets {
			if !strings.Contains(finding.Evidence[0].Detail, "workload_secret") {
				t.Fatalf("unexpected non-workload finding: %+v", finding)
			}
		}
	})
}

func TestWIFStaticRuleCatalogMetadata(t *testing.T) {
	cases := []struct {
		id        string
		severity  model.Severity
		family    model.Family
		cwe       []string
		owasp     []string
		specRefs  []string
		checkID   string
		normative model.NormativeLevel
	}{
		{wifSPIFFEInvalid, model.Medium, model.FamilyAuthSecurity, []string{"CWE-20", "CWE-287"}, []string{"MCP07"}, []string{"SEP-1933"}, "AUTH-08", model.NormativeMUST},
		{wifStaticSecret, model.High, model.FamilyTransportSecurity, []string{"CWE-798"}, []string{"MCP01", "MCP07"}, []string{"SEP-1933"}, "AUTH-08", model.NormativeSHOULD},
	}
	for _, tc := range cases {
		meta, ok := FindingMetadata(tc.id)
		if !ok || meta.ID != tc.id || meta.Severity != tc.severity || meta.Family != tc.family ||
			!slices.Equal(meta.Mappings.CWE, tc.cwe) || !slices.Equal(meta.Mappings.OWASP, tc.owasp) ||
			!slices.Equal(meta.Mappings.SpecRefs, tc.specRefs) || meta.Mappings.CheckID != tc.checkID ||
			meta.NormativeLevel != tc.normative || meta.Title == "" || meta.Summary == "" || meta.Remediation == "" {
			t.Fatalf("metadata %s = %+v (ok=%t)", tc.id, meta, ok)
		}
	}
}
