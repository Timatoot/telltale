package rules

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestEnvLeakFindingEmission(t *testing.T) {
	t.Parallel()
	handler := model.Location{Path: "server.py", StartLine: 5, EndLine: 10}
	lookupSpan := model.Location{Path: "server.py", StartLine: 7, EndLine: 7, StartColumn: 12, EndColumn: 31}
	dumpSpan := model.Location{Path: "server.py", StartLine: 14, EndLine: 14, StartColumn: 12, EndColumn: 28}

	lookupTool := model.ToolFact{
		ToolID:         "py:server.py:lookup",
		Name:           "lookup",
		Parameters:     []model.Parameter{{Name: "key", DeclaredType: "str"}},
		SourceLocation: &handler,
	}
	scalarLookupTool := model.ToolFact{
		ToolID:         "py:server.py:lookup_int",
		Name:           "lookup_int",
		Parameters:     []model.Parameter{{Name: "idx", DeclaredType: "int"}},
		SourceLocation: &handler,
	}
	dumpTool := model.ToolFact{
		ToolID:         "py:server.py:dump",
		Name:           "dump",
		Parameters:     []model.Parameter{{Name: "limit", DeclaredType: "int"}},
		SourceLocation: &handler,
	}
	envResource := model.ResourceFact{
		ResourceID:     "res:py:server.py:env://{key}",
		Name:           "env",
		URITemplate:    "env://{key}",
		Parameters:     []string{"key"},
		SourceLocation: &handler,
	}

	for _, verify := range []bool{false, true} {
		matches := []opengrep.SinkMatch{
			{
				ToolID:           lookupTool.ToolID,
				SurfaceID:        lookupTool.ToolID,
				HandlerSpan:      handler,
				RuleID:           "env-dynamic-lookup",
				NormalizedCallee: "os.environ.get",
				CallSpan:         lookupSpan,
				Span:             lookupSpan,
				TaintedParameter: "key",
			},
			{
				// Scalar non-string parameter must suppress env-dynamic-lookup.
				ToolID:           scalarLookupTool.ToolID,
				SurfaceID:        scalarLookupTool.ToolID,
				HandlerSpan:      handler,
				RuleID:           "env-dynamic-lookup",
				NormalizedCallee: "os.environ.get",
				CallSpan:         lookupSpan,
				Span:             lookupSpan,
				TaintedParameter: "idx",
			},
			{
				// env-exposure does not require a tainted parameter and must NOT be
				// suppressed even when the tool only accepts scalar parameters.
				ToolID:           dumpTool.ToolID,
				SurfaceID:        dumpTool.ToolID,
				HandlerSpan:      handler,
				RuleID:           "env-exposure",
				NormalizedCallee: "dict",
				CallSpan:         dumpSpan,
				Span:             dumpSpan,
				TaintedParameter: "",
			},
			{
				// Resource URI template parameter flowing into env-dynamic-lookup.
				SurfaceID:        envResource.ResourceID,
				HandlerSpan:      handler,
				RuleID:           "env-dynamic-lookup",
				NormalizedCallee: "os.getenv",
				CallSpan:         lookupSpan,
				Span:             lookupSpan,
				TaintedParameter: "key",
			},
		}

		res := EvaluateSurfaces([]model.ToolFact{lookupTool, scalarLookupTool, dumpTool}, []model.ResourceFact{envResource}, matches, verify)
		if verify {
			if len(res.Hypotheses) != 3 {
				t.Fatalf("verify=%v: got %d hypotheses (%+v), want 3", verify, len(res.Hypotheses), res.Hypotheses)
			}
			byHypothesis := make(map[string]VerificationHypothesis, len(res.Hypotheses))
			for _, h := range res.Hypotheses {
				byHypothesis[h.SurfaceID] = h
			}
			if h := byHypothesis[lookupTool.ToolID]; h.RuleID != envDynamicLookup || h.TaintedParameter != "key" || h.ToolID != lookupTool.ToolID {
				t.Fatalf("unexpected lookup hypothesis: %+v", h)
			}
			if h := byHypothesis[dumpTool.ToolID]; h.RuleID != envExposure || h.TaintedParameter != "" || h.ToolID != dumpTool.ToolID {
				t.Fatalf("unexpected dump hypothesis: %+v", h)
			}
			if h := byHypothesis[envResource.ResourceID]; h.RuleID != envDynamicLookup || h.TaintedParameter != "key" || h.ToolID != "" {
				t.Fatalf("unexpected resource hypothesis: %+v", h)
			}
		} else if len(res.Hypotheses) != 0 {
			t.Fatalf("verify=%v: static mode must emit 0 env hypotheses, got %+v", verify, res.Hypotheses)
		}
		if len(res.Findings) != 3 {
			t.Fatalf("verify=%v: got %d findings (%+v), want 3", verify, len(res.Findings), res.Findings)
		}

		bySurface := make(map[string]model.Finding, len(res.Findings))
		for _, f := range res.Findings {
			bySurface[f.SurfaceID] = f
			if f.Family != model.FamilyEnvLeak || f.Severity != model.High ||
				f.StaticStatus != model.Suspected || f.DynamicStatus != model.NotRun ||
				f.Origin != model.OriginStatic || f.Confidence != model.ConfidenceMedium ||
				f.Fingerprint == "" || !slices.Equal(f.Mappings.CWE, []string{"CWE-200"}) {
				t.Fatalf("verify=%v: unexpected env finding metadata: %+v", verify, f)
			}
		}

		if _, leaked := bySurface[scalarLookupTool.ToolID]; leaked {
			t.Fatalf("verify=%v: scalar int parameter must suppress ENV-DYNAMIC-LOOKUP", verify)
		}
		fLookup, ok := bySurface[lookupTool.ToolID]
		if !ok || fLookup.ID != envDynamicLookup || fLookup.ToolID != lookupTool.ToolID ||
			len(fLookup.Evidence) != 2 || fLookup.Evidence[0].Detail != "Tool parameter" ||
			fLookup.Evidence[0].RedactedExcerpt != "key" || fLookup.Evidence[1].RedactedExcerpt != "os.environ.get" {
			t.Fatalf("verify=%v: bad tool lookup finding: %+v", verify, fLookup)
		}
		fDump, ok := bySurface[dumpTool.ToolID]
		if !ok || fDump.ID != envExposure || fDump.ToolID != dumpTool.ToolID ||
			len(fDump.Evidence) != 2 || fDump.Evidence[0].Detail != "Process environment" ||
			fDump.Evidence[0].RedactedExcerpt != "" || fDump.Evidence[1].RedactedExcerpt != "dict" {
			t.Fatalf("verify=%v: bad dump finding: %+v", verify, fDump)
		}
		fRes, ok := bySurface[envResource.ResourceID]
		if !ok || fRes.ID != envDynamicLookup || fRes.ToolID != "" ||
			len(fRes.Evidence) != 2 || fRes.Evidence[0].Detail != "Resource parameter" ||
			fRes.Evidence[0].RedactedExcerpt != "key" || fRes.Evidence[1].RedactedExcerpt != "os.getenv" {
			t.Fatalf("verify=%v: bad resource lookup finding: %+v", verify, fRes)
		}
	}
}

func TestEnvDynamicLookupIgnoresEmptyParameter(t *testing.T) {
	t.Parallel()
	handler := model.Location{Path: "server.ts", StartLine: 1, EndLine: 5}
	span := model.Location{Path: "server.ts", StartLine: 3, EndLine: 3, StartColumn: 1, EndColumn: 20}
	tool := model.ToolFact{ToolID: "ts:server.ts:read", Name: "read", SourceLocation: &handler}
	// Static/unparameterized env-dynamic-lookup without a tainted parameter must not emit.
	matches := []opengrep.SinkMatch{{
		ToolID:           tool.ToolID,
		SurfaceID:        tool.ToolID,
		HandlerSpan:      handler,
		RuleID:           "env-dynamic-lookup",
		NormalizedCallee: "process.env",
		CallSpan:         span,
		Span:             span,
		TaintedParameter: "",
	}}
	res := Evaluate([]model.ToolFact{tool}, matches, false)
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for env-dynamic-lookup with empty TaintedParameter, got %+v", res.Findings)
	}
}
