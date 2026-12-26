package model

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
)

func TestProbeFingerprintWireFormat(t *testing.T) {
	const (
		ruleID   = "HTTP-STALE-DRAFT-ERROR-CODE"
		endpoint = "https://mcp.example.test/mcp"
		surface  = "server/discover"
		anchor   = "error.code=-32004"
	)
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(ruleID+"\x00"+endpoint+"\x00"+surface+"\x00"+anchor)))
	got := ProbeFingerprint(ruleID, endpoint, surface, anchor)
	if got != want {
		t.Fatalf("ProbeFingerprint = %q, want %q", got, want)
	}
	if got != Fingerprint(ruleID, endpoint, surface, anchor) {
		t.Fatalf("ProbeFingerprint diverged from the canonical NUL-separated hash")
	}
	if got != ProbeFingerprint(ruleID, endpoint, surface, anchor) {
		t.Fatalf("ProbeFingerprint is not deterministic")
	}
	distinct := []string{
		ProbeFingerprint(ruleID, endpoint, surface, anchor),
		ProbeFingerprint(ruleID+"-2", endpoint, surface, anchor),
		ProbeFingerprint(ruleID, endpoint+"/v2", surface, anchor),
		ProbeFingerprint(ruleID, endpoint, surface+"-2", anchor),
		ProbeFingerprint(ruleID, endpoint, surface, anchor+"-2"),
	}
	slices.Sort(distinct)
	if len(slices.Compact(distinct)) != len(distinct) {
		t.Fatal("ProbeFingerprint collided across distinct inputs")
	}
}

func TestScanReportSortV13Mappings(t *testing.T) {
	t.Parallel()
	r := ScanReport{
		Findings: []Finding{{
			ID:          "HTTP-TEST",
			Severity:    High,
			Fingerprint: "fp",
			Mappings: Mappings{
				CWE:      []string{"CWE-306", "CWE-200"},
				OWASP:    []string{"MCP07", "MCP01"},
				SpecRefs: []string{"SEP-2243", "RFC-9728"},
			},
		}},
	}
	r.Sort()
	m := r.Findings[0].Mappings
	if !slices.Equal(m.CWE, []string{"CWE-200", "CWE-306"}) ||
		!slices.Equal(m.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(m.SpecRefs, []string{"RFC-9728", "SEP-2243"}) {
		t.Fatalf("mappings not sorted: %+v", m)
	}
}
