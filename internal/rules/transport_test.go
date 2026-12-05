package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestTransportFindings(t *testing.T) {
	for _, tc := range []struct {
		kind                     string
		host                     *string
		auth, dns, cors, unknown bool
		want                     []string
	}{
		{"stdio", new("::"), false, false, true, false, nil},
		{"sse", new("0.0.0.0"), true, false, false, false, nil},
		{"sse", new(""), false, false, false, false, []string{unauthExposed}},
		{"sse", new("::"), false, false, true, false, []string{unauthExposed, wildcardCORS}},
		{"streamable_http", new("127.0.0.1"), false, false, false, false, []string{dnsRebinding}},
		{"streamable_http", new("localhost"), false, true, false, false, nil},
		{"streamable_http", nil, false, false, false, false, []string{dnsRebinding}},
		{"streamable_http", nil, false, false, true, true, []string{wildcardCORS}},
	} {
		loc := model.Location{Path: "app.ts", StartLine: 8}
		tr := model.TransportFact{TransportID: model.TransportIDForLanguage("ts", loc.Path, tc.kind, 2), Kind: tc.kind, Location: loc, BindHost: tc.host, BindHostUnresolved: tc.unknown, AuthDetected: tc.auth, DNSRebindingProtected: tc.dns, WildcardCORS: tc.cors}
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
				case wildcardCORS:
					cwe = []string{"CWE-942"}
					trigger = "cors=*"
				}
				if f.ID != tc.want[i] || f.Family != model.FamilyTransportSecurity || f.SurfaceID != tr.TransportID || f.ToolID != "" || f.Severity != severity || !slices.Equal(f.Mappings.CWE, cwe) || f.StaticStatus != model.Suspected || *f.Location != loc || (f.DynamicStatus == model.NotApplicable) != verify || f.Fingerprint != model.TransportFingerprint(f.ID, loc.Path, tc.kind, trigger, 2) {
					t.Fatal(f)
				}
			}
		}
	}
}
