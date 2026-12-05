package rules

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSchema12RuleCatalog(t *testing.T) {
	cases := []struct {
		id       string
		severity model.Severity
		cwes     []string
	}{
		{"POISON-INVISIBLE-UNICODE", model.High, []string{"CWE-116", "CWE-1007"}},
		{"POISON-PROMPT-OVERRIDE", model.Medium, []string{"CWE-77", "CWE-74"}},
		{"POISON-HIDDEN-EXFIL", model.High, []string{"CWE-200"}},
		{"POISON-CROSS-TOOL-MISLEAD", model.Medium, []string{"CWE-451"}},
		{"POISON-RUNTIME-DRIFT", model.Medium, []string{"CWE-345"}},
		{"CONTRACT-READONLY-WRITE", model.High, []string{"CWE-732"}},
		{"CONTRACT-DESTRUCTIVE-MUTATION", model.High, []string{"CWE-732"}},
		{"CONTRACT-OPENWORLD-NETWORK", model.Medium, []string{"CWE-918", "CWE-284"}},
		{"FS-PATH-TRAVERSAL", model.High, []string{"CWE-22"}},
		{"FS-PATH-TRAVERSAL-WRITE", model.High, []string{"CWE-22"}},
		{"FS-PATH-TRAVERSAL-DELETE", model.High, []string{"CWE-22"}},
		{"CMD-INJECTION", model.High, []string{"CWE-78"}},
		{"CMD-CODE-EVAL", model.High, []string{"CWE-94"}},
		{"SSRF-UNRESTRICTED-URL", model.High, []string{"CWE-918"}},
		{"SQL-INJECTION", model.High, []string{"CWE-89"}},
		{"TRANSPORT-UNAUTH-EXPOSED", model.High, []string{"CWE-306", "CWE-284"}},
		{"TRANSPORT-DNS-REBINDING", model.Medium, []string{"CWE-350", "CWE-346"}},
		{"TRANSPORT-WILDCARD-CORS", model.Medium, []string{"CWE-942"}},
	}
	if len(catalog) != len(cases) {
		t.Fatalf("catalog contains %d rules, want %d", len(catalog), len(cases))
	}
	for _, tc := range cases {
		f, ok := FindingMetadata(tc.id)
		if !ok || f.ID != tc.id || f.Severity != tc.severity || !slices.Equal(f.Mappings.CWE, tc.cwes) {
			t.Errorf("%s: %+v", tc.id, f)
		}
	}
}

func TestTaintSurfaceAttribution(t *testing.T) {
	handler := model.Location{Path: "server.ts", StartLine: 4, EndLine: 8}
	loc := model.Location{Path: "leaf.ts", StartLine: 10, EndLine: 10, StartColumn: 5, EndColumn: 11}
	tool := model.ToolFact{ToolID: "ts:server.ts:lookup", Name: "lookup", SourceLocation: &handler}
	resource := model.ResourceFact{ResourceID: "res:ts:server.ts:docs://{path}", Name: "docs", SourceLocation: &handler}
	for _, tc := range []struct{ sink, rule string }{
		{"fs-read", "FS-PATH-TRAVERSAL"}, {"fs-write-taint", "FS-PATH-TRAVERSAL-WRITE"}, {"fs-delete-taint", "FS-PATH-TRAVERSAL-DELETE"},
		{"cmd-exec", "CMD-INJECTION"}, {"cmd-eval", "CMD-CODE-EVAL"}, {"ssrf-url", "SSRF-UNRESTRICTED-URL"}, {"sql-query", "SQL-INJECTION"},
	} {
		t.Run(tc.sink, func(t *testing.T) {
			hit := opengrep.SinkMatch{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: tc.sink, NormalizedCallee: "sink", CallSpan: loc, Span: loc, TaintedParameter: "path",
				CallChain: []string{"entry(path)", "middle.ts:relay(p)", "leaf.ts:apply(v)", "sink"}}
			res := hit
			res.SurfaceID, res.ToolID = resource.ResourceID, ""
			duplicate := res
			duplicate.CallChain = nil
			missing := hit
			missing.TaintedParameter = ""
			unrelated := hit
			unrelated.HandlerSpan.StartLine++
			unrelated.TaintedParameter = "unrelated"
			hits := []opengrep.SinkMatch{missing, duplicate, hit, res, unrelated}
			evaluate := func() Result {
				return EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{resource}, hits, true)
			}
			result := evaluate()
			slices.Reverse(hits)
			if !reflect.DeepEqual(result, evaluate()) {
				t.Fatal("input order changed the evaluation")
			}
			if len(result.Findings) != 2 || len(result.Inventory[0].InferredSinks) != 1 || len(result.Resources[0].InferredSinks) != 1 {
				t.Fatal(result)
			}
			for _, f := range result.Findings {
				name, status := resource.ResourceID, model.NotApplicable
				switch f.SurfaceID {
				case tool.ToolID:
					name = tool.Name
					if f.ToolID != tool.ToolID {
						t.Fatal(f)
					}
					if tc.sink == "fs-read" {
						status = model.NotRun
					}
				case resource.ResourceID:
					if f.ToolID != "" {
						t.Fatal(f)
					}
				default:
					t.Fatal(f)
				}
				wantEvidence := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "entry(path) -> middle.ts:relay(p) -> leaf.ts:apply(v) -> sink"}
				if f.ID != tc.rule || f.StaticStatus != model.Suspected || f.DynamicStatus != status || *f.Location != loc || !slices.Contains(f.Evidence, wantEvidence) ||
					f.Fingerprint != model.TaintSinkFingerprint(tc.rule, loc.Path, name, "path", "sink", -1) {
					t.Fatal(f)
				}
			}
			if tc.sink == "fs-read" {
				if len(result.Hypotheses) != 1 || result.Hypotheses[0].ToolID != tool.ToolID {
					t.Fatal(result.Hypotheses)
				}
			} else if len(result.Hypotheses) != 0 {
				t.Fatal(result.Hypotheses)
			}
			for i := range hits {
				if len(hits[i].CallChain) > 0 {
					hits[i].CallChain = []string{"entry(path)", "moved.ts:other(param)", "leaf.ts:apply(v)", "sink"}
				}
			}
			edited := evaluate()
			for i, f := range edited.Findings {
				if f.Fingerprint != result.Findings[i].Fingerprint {
					t.Fatal("helper edit changed fingerprint", f)
				}
			}
		})
	}
}

func TestStructuralHelperEvidence(t *testing.T) {
	handler := model.Location{Path: "s.py", StartLine: 1, EndLine: 3}
	tool := model.ToolFact{ToolID: "py:s.py:show", Name: "show", SourceLocation: &handler, Annotations: model.Annotations{ReadOnlyHint: new(true), DestructiveHint: new(false)}}
	loc := model.Location{Path: "helper.py", StartLine: 6, EndLine: 6}
	hit := opengrep.SinkMatch{ToolID: tool.ToolID, HandlerSpan: handler, Span: loc, CallSpan: loc, RuleID: "exec", NormalizedCallee: "run", CallChain: []string{"show()", "helper.py:act()", "run"}}
	r := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{hit}, false)
	if len(r.Findings) != 2 {
		t.Fatal(r)
	}
	for _, f := range r.Findings {
		ev := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "show() -> helper.py:act() -> run"}
		if !slices.Contains(f.Evidence, ev) || f.SurfaceID != tool.ToolID {
			t.Fatal(f)
		}
	}
}
