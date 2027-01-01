package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestWebSocketMissingOriginFindings(t *testing.T) {
	loc := model.Location{Path: "ws.ts", StartLine: 12}
	hosts := []*string{new("127.0.0.1"), new("0.0.0.0"), nil}
	for _, host := range hosts {
		for _, verify := range []bool{false, true} {
			tr := model.TransportFact{
				TransportID: "transport:ts:ws.ts:websocket#1",
				Kind:        model.KindWebSocket,
				Location:    loc,
				BindHost:    host,
			}
			hits := EvaluateTransports([]model.TransportFact{tr}, verify)
			if len(hits) != 1 {
				t.Fatalf("host=%v verify=%v: got %+v", host, verify, hits)
			}
			f := hits[0]
			if f.ID != wsMissingOrigin || f.Severity != model.High || f.Family != model.FamilyTransportSecurity ||
				!slices.Equal(f.Mappings.CWE, []string{"CWE-346"}) ||
				!slices.Equal(f.Mappings.OWASP, []string{"MCP07"}) ||
				f.NormativeLevel != model.NormativeMUST ||
				f.SurfaceID != tr.TransportID || f.ToolID != "" ||
				len(f.Evidence) != 1 || f.Evidence[0].Detail != "ws_missing_origin" ||
				f.Fingerprint != model.TransportFingerprint(wsMissingOrigin, loc.Path, model.KindWebSocket, "ws_missing_origin", 1) ||
				(f.DynamicStatus == model.NotApplicable) != verify {
				t.Fatalf("unexpected finding: %+v", f)
			}
		}
	}
	protected := model.TransportFact{
		TransportID:           "transport:ts:ws.ts:websocket#2",
		Kind:                  model.KindWebSocket,
		Location:              loc,
		BindHost:              new("127.0.0.1"),
		DNSRebindingProtected: true,
	}
	if hits := EvaluateTransports([]model.TransportFact{protected}, false); len(hits) != 0 {
		t.Fatalf("protected websocket emitted findings: %+v", hits)
	}
}

func TestWeakSessionIDGeneratorFindings(t *testing.T) {
	loc := model.Location{Path: "server.ts", StartLine: 20}
	tr := model.TransportFact{
		TransportID:            model.TransportIDForLanguage("ts", loc.Path, "streamable_http", 1),
		Kind:                   "streamable_http",
		Location:               loc,
		BindHost:               new("127.0.0.1"),
		AuthDetected:           true,
		DNSRebindingProtected:  true,
		WeakSessionIDGenerator: true,
	}
	for _, verify := range []bool{false, true} {
		hits := EvaluateTransports([]model.TransportFact{tr}, verify)
		if len(hits) != 1 {
			t.Fatalf("got %+v", hits)
		}
		f := hits[0]
		if f.ID != weakSessionID || f.Severity != model.Medium || f.Family != model.FamilyTransportSecurity ||
			!slices.Equal(f.Mappings.CWE, []string{"CWE-330"}) ||
			!slices.Equal(f.Mappings.OWASP, []string{"MCP07"}) ||
			f.NormativeLevel != model.NormativeMUST || f.SurfaceID != tr.TransportID ||
			len(f.Evidence) != 1 || f.Evidence[0].Detail != "weak_session_id_generator" ||
			f.Fingerprint != model.TransportFingerprint(weakSessionID, loc.Path, tr.Kind, "weak_session_id_generator", 1) ||
			(f.DynamicStatus == model.NotApplicable) != verify {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}
