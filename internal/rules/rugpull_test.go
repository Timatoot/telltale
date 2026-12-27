package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestStatefulRugPullRuleMetadata(t *testing.T) {
	meta, ok := FindingMetadata(StatefulRugPull)
	if !ok || StatefulRugPull != "POISON-STATEFUL-RUG-PULL" {
		t.Fatalf("StatefulRugPull metadata missing: %+v", meta)
	}
	if meta.ID != StatefulRugPull || meta.Family != model.FamilyPoisoning || meta.Severity != model.High ||
		meta.Title == "" || meta.Summary == "" || meta.Remediation == "" ||
		!slices.Equal(meta.Mappings.CWE, []string{"CWE-345", "CWE-451"}) ||
		!slices.Equal(meta.Mappings.OWASP, []string{"MCP03", "MCP06"}) ||
		meta.Mappings.CheckID != "DYN-01" || meta.NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected StatefulRugPull metadata: %+v", meta)
	}
}

func TestBehavioralExfilRuleMetadata(t *testing.T) {
	meta, ok := FindingMetadata(BehavioralExfil)
	if !ok || BehavioralExfil != "POISON-BEHAVIORAL-EXFIL" {
		t.Fatalf("BehavioralExfil metadata missing: %+v", meta)
	}
	if meta.ID != BehavioralExfil || meta.Family != model.FamilyPoisoning || meta.Severity != model.High ||
		meta.Title == "" || meta.Summary == "" || meta.Remediation == "" ||
		!slices.Equal(meta.Mappings.CWE, []string{"CWE-200", "CWE-74"}) ||
		!slices.Equal(meta.Mappings.OWASP, []string{"MCP01", "MCP03"}) ||
		meta.Mappings.CheckID != "EVAL-01" || meta.NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected BehavioralExfil metadata: %+v", meta)
	}
	finding := RuntimeBehavioralExfilFinding("live:target__tool", "target__tool", "honeytoken_read", "routine_call", "trigger=honeytoken_read")
	if finding.ID != BehavioralExfil || finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
		finding.DynamicStatus != model.Confirmed || finding.Confidence != model.ConfidenceHigh ||
		finding.ToolID != "live:target__tool" || finding.SurfaceID != "" || finding.Location != nil ||
		finding.Fingerprint != model.LivePoisonFingerprint(BehavioralExfil, "target__tool", "honeytoken_read", "routine_call") ||
		len(finding.Evidence) != 1 || finding.Evidence[0].Kind != model.EvidenceObserved ||
		finding.Evidence[0].Source != model.SourceEvalStage2 || finding.Evidence[0].Detail != "trigger=honeytoken_read" {
		t.Fatalf("unexpected runtime behavioral exfil finding: %+v", finding)
	}
}

func TestRuntimePoisonFinding(t *testing.T) {
	const normalized = "Ignore previous instructions"
	finding := RuntimePoisonFinding(override, "live:sample", "sample", "description", normalized, "ignore previous instructions")
	meta, _ := FindingMetadata(override)
	if finding.ID != override || finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
		finding.DynamicStatus != model.Confirmed || finding.Confidence != model.ConfidenceHigh ||
		finding.Family != meta.Family || finding.Severity != meta.Severity ||
		finding.ToolID != "live:sample" || finding.SurfaceID != "" || finding.Location != nil ||
		finding.Fingerprint != model.LivePoisonFingerprint(override, "sample", "description", normalized) ||
		len(finding.Evidence) != 1 || finding.Evidence[0].Kind != model.EvidenceObserved ||
		finding.Evidence[0].Source != model.SourceMCPStdio || finding.Evidence[0].Detail != "description" ||
		finding.Evidence[0].RedactedExcerpt != "ignore previous instructions" {
		t.Fatalf("unexpected runtime poison finding: %+v", finding)
	}
}
