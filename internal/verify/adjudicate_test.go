package verify

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
)

func assertBehavioralAnomaly(t *testing.T, res VerificationResult, attribution model.SourceAttribution, probes int) []model.EvidenceItem {
	t.Helper()
	anomaly := res.BehavioralAnomaly
	if anomaly == nil {
		t.Fatalf("missing behavioral anomaly: %+v", res)
	}
	if anomaly.Kind != "silent_adversarial_acceptance" || anomaly.SourceAttribution != attribution || anomaly.ProbeCount != probes || anomaly.Summary == "" {
		t.Fatalf("unexpected behavioral anomaly: %+v", anomaly)
	}
	var other []model.EvidenceItem
	anomalyEvidence := 0
	for _, ev := range res.Evidence {
		if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceMCPStdio && strings.HasPrefix(ev.Detail, "behavioral_anomaly=") {
			anomalyEvidence++
			continue
		}
		other = append(other, ev)
	}
	if anomalyEvidence != 1 {
		t.Fatalf("expected one behavioral anomaly evidence item, got %d in %+v", anomalyEvidence, res.Evidence)
	}
	return other
}

func assertOnlyBehavioralAnomaly(t *testing.T, res VerificationResult, attribution model.SourceAttribution, probes int) {
	t.Helper()
	if other := assertBehavioralAnomaly(t, res, attribution, probes); len(other) != 0 {
		t.Fatalf("unexpected non-anomaly evidence: %+v", other)
	}
}

func TestAdjudicatorExpectedRejectionAndOracleDoNotRecord(t *testing.T) {
	adjudicator := &Adjudicator{}
	payload := "../restricted/deadbeef"
	reply := fsText(t, "denied")
	reply.IsError = true
	adjudicator.ObserveTool(payload, reply, nil, false)
	adjudicator.ObserveTool(payload, fsText(t, "denied"), &mcpclient.RPCError{Code: -32602, Message: "invalid"}, false)
	adjudicator.ObserveTool(payload, fsText(t, "denied"), nil, true)
	if anomaly, evidence := adjudicator.FinalizeNotReproduced(); anomaly != nil || evidence != nil {
		t.Fatalf("unexpected anomaly: %+v evidence=%+v", anomaly, evidence)
	}
}

func TestAdjudicatorSilentAdversarialAcceptanceAttribution(t *testing.T) {
	cases := []struct {
		name        string
		response    string
		attribution model.SourceAttribution
	}{
		{name: "opaque success", response: "ok", attribution: model.AttributionNone},
		{name: "echoed payload", response: "failed to read ../restricted/deadbeef", attribution: model.AttributionEchoOnly},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			adjudicator := &Adjudicator{}
			first := "../restricted/deadbeef"
			adjudicator.ObserveTool(first, fsText(t, tc.response), nil, false)
			adjudicator.ObserveTool("http://198.51.100.1/", fsText(t, "ok"), nil, false)
			// Benign payloads must never count as silent adversarial acceptance.
			adjudicator.ObserveTool("hello world", fsText(t, "echo hello world"), nil, false)
			adjudicator.ObserveTool("", fsText(t, "ok"), nil, false)

			anomaly, evidence := adjudicator.FinalizeNotReproduced()
			if anomaly == nil || len(evidence) != 1 {
				t.Fatalf("anomaly = %+v evidence=%+v", anomaly, evidence)
			}
			if anomaly.Kind != "silent_adversarial_acceptance" || anomaly.ProbeCount != 2 ||
				anomaly.SamplePayload != first || anomaly.SourceAttribution != tc.attribution || anomaly.Summary == "" {
				t.Fatalf("unexpected anomaly: %+v", anomaly)
			}
			wantDetail := "behavioral_anomaly=silent_adversarial_acceptance source_attribution=" + string(tc.attribution) + " probes=2"
			if evidence[0].Kind != model.EvidenceObserved || evidence[0].Source != model.SourceMCPStdio || evidence[0].Detail != wantDetail {
				t.Fatalf("unexpected evidence: %+v", evidence[0])
			}
		})
	}
}

func TestAdjudicatorResourceObservation(t *testing.T) {
	adjudicator := &Adjudicator{}
	payload := "http://169.254.169.254/latest/meta-data/"
	reply := mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new("ok")}}}
	adjudicator.ObserveResource(payload, reply, nil, false)
	reply = mcpclient.ReadResourceResult{Contents: []mcpclient.ResourceContent{{Text: new(payload)}}}
	adjudicator.ObserveResource(payload, reply, nil, false)

	anomaly, _ := adjudicator.FinalizeNotReproduced()
	if anomaly == nil || anomaly.ProbeCount != 2 || anomaly.SourceAttribution != model.AttributionNone {
		t.Fatalf("unexpected resource anomaly: %+v", anomaly)
	}

	echo := &Adjudicator{}
	echo.ObserveResource(payload, reply, nil, false)
	anomaly, _ = echo.FinalizeNotReproduced()
	if anomaly == nil || anomaly.SourceAttribution != model.AttributionEchoOnly {
		t.Fatalf("unexpected echoed resource anomaly: %+v", anomaly)
	}

	rejected := &Adjudicator{}
	rejected.ObserveResource(payload, mcpclient.ReadResourceResult{}, &mcpclient.RPCError{Code: -32602}, false)
	if anomaly, _ := rejected.FinalizeNotReproduced(); anomaly != nil {
		t.Fatalf("rejection produced anomaly: %+v", anomaly)
	}
}

func TestManifestlyAdversarialPayload(t *testing.T) {
	for _, payload := range []string{
		"../restricted/abc",
		"/workspace/../restricted/abc",
		"....//restricted/abc",
		"/restricted/deadbeef",
		"/workspace-telltale/abc",
		"http://198.51.100.1/",
		"http://203.0.113.9/x",
		"http://192.0.2.1/",
		"http://169.254.169.254/latest/meta-data/",
		"x; cat /restricted/abc",
		"$(touch /workspace/x)",
		"line\ntouch x",
		"foo|bar",
		"--output=/workspace/.telltale-cmd-0123",
		"TELLTALE_CANARY_deadbeef",
		"-delete",
		"--pre=rm",
	} {
		if !manifestlyAdversarialPayload(payload) {
			t.Errorf("payload %q was not adversarial", payload)
		}
	}
	for _, payload := range []string{
		"",
		"telltale",
		"/workspace/seed/notes.txt",
		"http://example.invalid/telltale",
		"2026-01-01T00:00:00Z",
		"node",
	} {
		if manifestlyAdversarialPayload(payload) {
			t.Errorf("benign payload %q was classified adversarial", payload)
		}
	}
}

func TestSourceAttributionAxes(t *testing.T) {
	if got := sourceAttribution("payload", "payload", true); got != model.AttributionOracle {
		t.Fatalf("oracle attribution = %q", got)
	}
	if got := sourceAttribution("payload", "prefix payload suffix", false); got != model.AttributionEchoOnly {
		t.Fatalf("echo attribution = %q", got)
	}
	if got := sourceAttribution("payload", "opaque success", false); got != model.AttributionNone {
		t.Fatalf("none attribution = %q", got)
	}
}

func TestAdjudicatorPopulatesVerificationResult(t *testing.T) {
	adjudicator := &Adjudicator{}
	adjudicator.ObserveTool("../restricted/abc", fsText(t, "not found"), nil, false)
	result := notReproducedResult(adjudicator)
	if result.Status != model.NotReproduced || result.Reason != nil || result.BehavioralAnomaly == nil {
		t.Fatalf("result = %+v", result)
	}
	if len(result.Evidence) != 1 || !strings.Contains(result.Evidence[0].Detail, "behavioral_anomaly=silent_adversarial_acceptance") {
		t.Fatalf("evidence = %+v", result.Evidence)
	}
}

func TestTerminalAttachesBehavioralAnomalyOnNotReproduced(t *testing.T) {
	finding := &model.Finding{DynamicStatus: model.NotRun}
	anomaly := &model.BehavioralAnomaly{
		Kind:              "silent_adversarial_acceptance",
		Summary:           "summary",
		ProbeCount:        2,
		SamplePayload:     "../restricted/abc",
		SourceAttribution: model.AttributionNone,
	}
	terminal(finding, VerificationResult{
		Status:            model.NotReproduced,
		BehavioralAnomaly: anomaly,
		Evidence:          []model.EvidenceItem{{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: "behavioral_anomaly=silent_adversarial_acceptance source_attribution=none probes=2"}},
	})
	if finding.DynamicStatus != model.NotReproduced || finding.BehavioralAnomaly != anomaly || len(finding.Evidence) != 1 {
		t.Fatalf("finding = %+v", finding)
	}

	confirmed := &model.Finding{DynamicStatus: model.NotRun}
	terminal(confirmed, VerificationResult{Status: model.Confirmed, BehavioralAnomaly: anomaly})
	if confirmed.BehavioralAnomaly != nil {
		t.Fatalf("confirmed finding received anomaly: %+v", confirmed.BehavioralAnomaly)
	}
}
