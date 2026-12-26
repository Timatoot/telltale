package audit

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func scanP2Fixture(t *testing.T, name string) Result {
	t.Helper()
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "testdata", "fixtures", name),
		FailOn:   "critical",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	return result
}

func TestP2WIFFixtures(t *testing.T) {
	vuln := scanP2Fixture(t, "p2_wif/vuln")
	byID := make(map[string][]model.Finding)
	for _, finding := range vuln.Report.Findings {
		byID[finding.ID] = append(byID[finding.ID], finding)
		if finding.Origin != model.OriginStatic || finding.StaticStatus != model.Suspected ||
			finding.DynamicStatus != model.NotRun || len(finding.Fingerprint) != 64 ||
			len(finding.Evidence) == 0 || finding.Location == nil {
			t.Fatalf("unexpected P2 WIF fixture finding: %+v", finding)
		}
		switch finding.ID {
		case "AUTH-WIF-SPIFFE-INVALID":
			if finding.Severity != model.Medium || finding.Family != model.FamilyAuthSecurity ||
				finding.Mappings.CheckID != "AUTH-08" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-287"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1933"}) ||
				finding.NormativeLevel != model.NormativeMUST {
				t.Fatalf("unexpected SPIFFE finding metadata: %+v", finding)
			}
		case "TRANSPORT-WIF-STATIC-SECRET":
			if finding.Severity != model.High || finding.Family != model.FamilyTransportSecurity ||
				finding.Mappings.CheckID != "AUTH-08" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-798"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1933"}) ||
				finding.NormativeLevel != model.NormativeSHOULD {
				t.Fatalf("unexpected WIF static-secret finding metadata: %+v", finding)
			}
		default:
			t.Fatalf("unexpected P2 WIF fixture finding ID %s: %+v", finding.ID, finding)
		}
	}
	if len(byID["AUTH-WIF-SPIFFE-INVALID"]) != 3 {
		t.Fatalf("AUTH-WIF-SPIFFE-INVALID findings = %d, want 3: %+v",
			len(byID["AUTH-WIF-SPIFFE-INVALID"]), vuln.Report.Findings)
	}
	if len(byID["TRANSPORT-WIF-STATIC-SECRET"]) != 6 {
		t.Fatalf("TRANSPORT-WIF-STATIC-SECRET findings = %d, want 6: %+v",
			len(byID["TRANSPORT-WIF-STATIC-SECRET"]), vuln.Report.Findings)
	}
	for _, finding := range vuln.Report.Findings {
		for _, excerpt := range []string{finding.Evidence[0].Detail, finding.Evidence[0].RedactedExcerpt} {
			for _, leaked := range []string{
				"p2-wif-hardcoded-client-secret-value",
				"p2-wif-hardcoded-workload-secret-value",
				"p2-wif-authsettings-hardcoded-secret",
				"p2-wif-ts-hardcoded-client-secret-value",
				"p2-wif-ts-hardcoded-workload-secret-value",
				"p2-wif-ts-hardcoded-private-key-value",
			} {
				if strings.Contains(excerpt, leaked) {
					t.Fatalf("P2 WIF fixture finding leaked literal secret %q: %+v", leaked, finding)
				}
			}
		}
	}

	benign := scanP2Fixture(t, "p2_wif/benign")
	if len(benign.Report.Findings) != 0 {
		t.Fatalf("benign P2 WIF fixture findings = %+v, want none", benign.Report.Findings)
	}
}
