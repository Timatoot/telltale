package report

import (
	"bytes"
	"encoding/json"
	"html"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func behavioralAnomalyFixture() model.ScanReport {
	r := probeReportFixture()
	r.Target.Mode = "verify"
	r.Target.RepoName = "repo"
	r.Target.Languages = []string{"python"}
	r.Target.Endpoint = ""
	r.Target.ProtocolEra = ""
	r.Findings[0].DynamicStatus = model.NotReproduced
	r.Findings[0].BehavioralAnomaly = &model.BehavioralAnomaly{
		Kind:              "silent_adversarial_acceptance",
		Summary:           "Tool returned success without an oracle hit.",
		ProbeCount:        3,
		SamplePayload:     "../restricted/abc",
		SourceAttribution: model.AttributionEchoOnly,
	}
	r.ApplyPolicy(model.Policy{})
	return r
}

func TestBehavioralAnomalyJSONRenderingAndSanitization(t *testing.T) {
	const hostile = "\x1b[31m<script>\u202e " + testCanary
	r := behavioralAnomalyFixture()
	r.Findings[0].BehavioralAnomaly.Summary = hostile
	r.Findings[0].BehavioralAnomaly.SamplePayload = hostile
	r.Findings[0].BehavioralAnomaly.Kind = "silent_adversarial_acceptance" + hostile
	r.Findings[0].BehavioralAnomaly.SourceAttribution = model.SourceAttribution("echo_only" + hostile)
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("renderer mutated input: %v", err)
	}
	if bytes.Contains(raw, []byte(testCanary)) || bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("anomaly leaked hostile content: %s", raw)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	anomaly := got.Findings[0].BehavioralAnomaly
	if anomaly == nil || anomaly.ProbeCount != 3 ||
		!strings.Contains(anomaly.Kind, "<U+001B>[31m<script><U+202E> [REDACTED]") ||
		!strings.Contains(anomaly.Summary, "<U+001B>[31m<script><U+202E> [REDACTED]") ||
		!strings.Contains(anomaly.SamplePayload, "<U+001B>[31m<script><U+202E> [REDACTED]") ||
		!strings.Contains(string(anomaly.SourceAttribution), "<U+001B>[31m<script><U+202E> [REDACTED]") {
		t.Fatalf("unexpected sanitized anomaly: %+v", anomaly)
	}
}

func TestBehavioralAnomalySARIFTerminalAndHTML(t *testing.T) {
	r := behavioralAnomalyFixture()
	sarif, err := RenderSARIF(&r, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(sarif, &log); err != nil {
		t.Fatal(err)
	}
	props := log.Runs[0].Results[0].Properties
	if props["behavioral_anomaly"] != "silent_adversarial_acceptance" || props["source_attribution"] != "echo_only" {
		t.Fatalf("missing SARIF anomaly properties: %+v", props)
	}

	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(terminal), "behavioral_anomaly=silent_adversarial_acceptance source_attribution=echo_only probes=3 sample_payload=../restricted/abc") {
		t.Fatalf("terminal missing anomaly: %s", terminal)
	}

	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	display := html.UnescapeString(string(page))
	for _, want := range []string{
		"Behavioral anomaly: silent_adversarial_acceptance",
		"Source: echo_only",
		"Probes: 3",
		"Tool returned success without an oracle hit.",
		"../restricted/abc",
	} {
		if !strings.Contains(display, want) {
			t.Errorf("HTML omitted %q", want)
		}
	}
}

func TestBehavioralAnomalyAbsentKeepsReportsUnchanged(t *testing.T) {
	r := probeReportFixture()
	r.Findings[0].DynamicStatus = model.NotReproduced
	raw, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := RenderSARIF(&r, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	for name, output := range map[string][]byte{"json": raw, "sarif": sarif, "terminal": terminal, "html": page} {
		for _, needle := range []string{"behavioral_anomaly", "source_attribution", "behavioral-anomaly", "Behavioral anomaly"} {
			if bytes.Contains(output, []byte(needle)) {
				t.Errorf("%s emitted %q without anomaly", name, needle)
			}
		}
	}
}

func TestHTMLFormatEvidenceRetryApplied(t *testing.T) {
	for _, tc := range []struct {
		name        string
		item        model.EvidenceItem
		wantPayload string
		wantMeta    []evidenceField
	}{
		{
			name: "mcp stdio telemetry",
			item: model.EvidenceItem{
				Kind:   model.EvidenceObserved,
				Source: model.SourceMCPStdio,
				Detail: "boundary_claim=run_cmd_workspace_placeholder payload=../restricted/abc%00.json variant=raw content_path=content[0].text error_feedback_retry=applied",
			},
			wantPayload: "../restricted/abc%00.json",
			wantMeta: []evidenceField{
				{"boundary claim", "run_cmd_workspace_placeholder"},
				{"variant", "raw"},
				{"content path", "content[0].text"},
				{"error feedback retry", "applied"},
			},
		},
		{
			name: "seccomp openat path",
			item: model.EvidenceItem{
				Kind:   model.EvidenceObserved,
				Source: model.SourceSeccomp,
				Detail: "boundary_claim=run_cmd_workspace_placeholder payload=../restricted/abc syscall=openat path=/restricted/abc error_feedback_retry=applied",
			},
			wantPayload: "../restricted/abc",
			wantMeta: []evidenceField{
				{"boundary claim", "run_cmd_workspace_placeholder"},
				{"syscall", "openat"},
				{"path", "/restricted/abc"},
				{"error feedback retry", "applied"},
			},
		},
		{
			name: "inotify open",
			item: model.EvidenceItem{
				Kind:   model.EvidenceObserved,
				Source: model.SourceSandboxInotify,
				Detail: "boundary_claim=run_cmd_workspace_placeholder payload=../restricted/abc event=IN_OPEN mount=/restricted name=abc error_feedback_retry=applied",
			},
			wantPayload: "../restricted/abc",
			wantMeta: []evidenceField{
				{"boundary claim", "run_cmd_workspace_placeholder"},
				{"event", "IN_OPEN"},
				{"mount", "/restricted"},
				{"name", "abc"},
				{"error feedback retry", "applied"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := formatEvidence(tc.item)
			if got == nil {
				t.Fatalf("formatEvidence returned nil for %q", tc.item.Detail)
			}
			if got.Payload != tc.wantPayload {
				t.Fatalf("payload = %q, want %q", got.Payload, tc.wantPayload)
			}
			if len(got.Metadata) != len(tc.wantMeta) {
				t.Fatalf("metadata = %+v, want %+v", got.Metadata, tc.wantMeta)
			}
			for i := range tc.wantMeta {
				if got.Metadata[i] != tc.wantMeta[i] {
					t.Fatalf("metadata[%d] = %+v, want %+v", i, got.Metadata[i], tc.wantMeta[i])
				}
			}
		})
	}
}
