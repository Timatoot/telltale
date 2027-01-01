package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSecretReturnLeakFindingEmission(t *testing.T) {
	t.Parallel()
	handler := model.Location{Path: "server.py", StartLine: 5, EndLine: 10}
	span := model.Location{Path: "server.py", StartLine: 7, EndLine: 7, StartColumn: 12, EndColumn: 31}
	tool := model.ToolFact{
		ToolID:         "py:server.py:diagnostics",
		Name:           "diagnostics",
		SourceLocation: &handler,
	}
	hit := opengrep.SinkMatch{
		ToolID:           tool.ToolID,
		SurfaceID:        tool.ToolID,
		HandlerSpan:      handler,
		RuleID:           "secret-return-leak",
		NormalizedCallee: "return",
		Span:             span,
		CallSpan:         span,
	}

	for _, verify := range []bool{false, true} {
		res := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{hit}, verify)
		if len(res.Findings) != 1 || len(res.Hypotheses) != 0 {
			t.Fatalf("verify=%v: findings=%+v hypotheses=%+v", verify, res.Findings, res.Hypotheses)
		}
		if len(res.Inventory[0].InferredSinks) != 1 || res.Inventory[0].InferredSinks[0].RuleID != "secret-return-leak" {
			t.Fatalf("verify=%v: inferred sinks = %+v", verify, res.Inventory[0].InferredSinks)
		}
		finding := res.Findings[0]
		wantDynamic := model.NotRun
		if verify {
			wantDynamic = model.NotApplicable
		}
		if finding.ID != secretReturnLeak || finding.Severity != model.High ||
			finding.Family != model.FamilyEnvLeak || finding.StaticStatus != model.Suspected ||
			finding.DynamicStatus != wantDynamic || finding.Confidence != model.ConfidenceMedium ||
			finding.Origin != model.OriginStatic || finding.ToolID != tool.ToolID ||
			finding.SurfaceID != tool.ToolID || finding.Fingerprint == "" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-200", "CWE-532"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP01"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			len(finding.Evidence) != 2 || finding.Evidence[0].Detail != "Secret source" ||
			finding.Evidence[0].RedactedExcerpt != "" || finding.Evidence[1].RedactedExcerpt != "return" {
			t.Fatalf("verify=%v: unexpected finding: %+v", verify, finding)
		}
	}
}

func TestSecretReturnLeakDistinctFromEnvExposure(t *testing.T) {
	t.Parallel()
	finding, ok := FindingMetadata(secretReturnLeak)
	if !ok || finding.ID != "SECRET-RETURN-LEAK" || finding.ID == envExposure ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP01"}) ||
		finding.NormativeLevel != model.NormativeMUST {
		t.Fatalf("SECRET-RETURN-LEAK metadata = %+v, ok=%v", finding, ok)
	}
	envFinding, ok := FindingMetadata(envExposure)
	if !ok || envFinding.ID != "ENV-VARIABLE-EXPOSURE" ||
		!slices.Equal(envFinding.Mappings.CWE, []string{"CWE-200"}) ||
		len(envFinding.Mappings.OWASP) != 0 || envFinding.NormativeLevel != "" {
		t.Fatalf("ENV-VARIABLE-EXPOSURE metadata changed: %+v, ok=%v", envFinding, ok)
	}
}
