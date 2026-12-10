package rules

import (
	"reflect"
	"slices"
	"strings"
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
		{"CMD-ARG-INJECTION", model.High, []string{"CWE-88"}},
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
		{"cmd-arg-exec", "CMD-ARG-INJECTION"},
	} {
		t.Run(tc.sink, func(t *testing.T) {
			hit := opengrep.SinkMatch{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: tc.sink, NormalizedCallee: "sink", CallSpan: loc, Span: loc, TaintedParameter: "path",
				CallChain: []string{"entry(path)", "middle.ts:relay(p)", "leaf.ts:apply(v)", "sink"}}
			if tc.rule == cmdArgInjection {
				hit.BinaryHint = "git"
			}
			res := hit
			res.SurfaceID, res.ToolID = resource.ResourceID, ""
			duplicate := res
			duplicate.CallChain = nil
			duplicate.BinaryHint = ""
			noHint := hit
			noHint.BinaryHint = ""
			missing := hit
			missing.TaintedParameter = ""
			unrelated := hit
			unrelated.HandlerSpan.StartLine++
			unrelated.TaintedParameter = "unrelated"
			hits := []opengrep.SinkMatch{missing, duplicate, noHint, hit, res, unrelated}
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
				name, status := resource.ResourceID, model.NotRun
				if tc.sink == "ssrf-url" || tc.sink == "sql-query" {
					status = model.NotApplicable
				}
				switch f.SurfaceID {
				case tool.ToolID:
					name = tool.Name
					if f.ToolID != tool.ToolID {
						t.Fatal(f)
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
			if tc.sink != "ssrf-url" && tc.sink != "sql-query" {
				if len(result.Hypotheses) != 2 {
					t.Fatal(result.Hypotheses)
				}
				for _, h := range result.Hypotheses {
					if h.RuleID != tc.rule || h.TaintedParameter != "path" || h.BinaryHint != hit.BinaryHint ||
						(h.SurfaceID != tool.ToolID && h.SurfaceID != resource.ResourceID) ||
						(h.SurfaceID == tool.ToolID && h.ToolID != tool.ToolID) ||
						(h.SurfaceID == resource.ResourceID && h.ToolID != "") {
						t.Fatal(h)
					}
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

func TestScalarNonStringTypes(t *testing.T) {
	for _, tc := range []struct {
		types []string
		want  bool
	}{
		{[]string{
			"int", "float", "bool", "builtins.int", "builtins.float", "builtins.bool",
			"number", "integer", "boolean", "bigint",
			"Optional[int]", "typing.Optional[float]", "typing_extensions.Optional[bool]",
			"int | None", "int | float | None", "number | undefined", "boolean | null",
			"Union[int, NoneType]", "typing.Union[int, float]", "typing_extensions.Union[bool, Optional[float]]",
			"Annotated[int, Field(description='a, ] | b')]",
			"Optional[typing.Annotated[Union[int, float], Field(values=[1, 2])]]",
			"\tint |\n float ", strings.Repeat("Optional[", 8) + "int" + strings.Repeat("]", 8),
		}, true},
		{[]string{
			"", "str", "string", "Any", "unknown", "object", "CrawlID", "Literal[1]",
			"list[int]", "dict[str, int]", "int | str", "Union[int, str]", "number | string",
			"Optional[Union[float, str]]", "Annotated[str, Field()]", "None", "null | undefined",
			"Optional[None]", "typing.typing_extensions.Optional[int]", "builtins.number",
			"int |", "| int", "number || undefined", "Union[int,, bool]", "Optional[int, str]",
			"Optional[int", "Optional[int]]", "Annotated[int]", "Annotated[int,]", "Annotated[int, Field(])]",
			strings.Repeat("Optional[", 9) + "int" + strings.Repeat("]", 9),
			strings.Repeat(" ", maxScalarTypeBytes) + "int",
		}, false},
	} {
		for _, typ := range tc.types {
			if got := isScalarNonStringType(typ); got != tc.want {
				t.Errorf("isScalarNonStringType(%.100q) = %t, want %t", typ, got, tc.want)
			}
		}
	}
}

func TestScalarParameterTaintFiltering(t *testing.T) {
	loc := model.Location{Path: "app.py", StartLine: 1, EndLine: 20}
	const toolID = "py:app.py:lookup"
	arg := model.Parameter{Name: "value"}
	tool := model.ToolFact{
		ToolID: toolID, Name: "lookup", SourceLocation: &loc,
		Annotations: model.Annotations{ReadOnlyHint: new(true)},
	}
	var hits []opengrep.SinkMatch
	for i, sink := range []string{"fs-read", "fs-write-taint", "fs-delete-taint", "cmd-exec", "cmd-eval", "cmd-arg-exec", "sql-query", "ssrf-url", "fs-write"} {
		call := model.Location{Path: loc.Path, StartLine: i + 2, EndLine: i + 2}
		hits = append(hits, opengrep.SinkMatch{
			ToolID: toolID, HandlerSpan: loc, RuleID: sink, NormalizedCallee: "sink",
			Span: call, CallSpan: call, TaintedParameter: arg.Name,
		})
	}
	for _, tc := range []struct {
		typ       string
		uncertain bool
		suppress  bool
	}{
		{typ: "int", suppress: true},
		{typ: "float", suppress: true},
		{typ: "bool", suppress: true},
		{typ: "Optional[int]", suppress: true},
		{typ: "int | None", suppress: true},
		{typ: "Annotated[int, Field(...)]", suppress: true},
		{typ: "integer", suppress: true},
		{typ: "number", suppress: true},
		{typ: "boolean", suppress: true},
		{typ: "bigint", suppress: true},
		{typ: "number", uncertain: true},
		{typ: "str"}, {typ: ""}, {typ: "Any"}, {typ: "int | str"},
		{typ: "Union[int, str]"}, {typ: "number | string"}, {typ: "CrawlID"},
	} {
		arg.DeclaredType, arg.TypeUncertain = tc.typ, tc.uncertain
		tool.Parameters = []model.Parameter{arg}
		got := Evaluate([]model.ToolFact{tool}, hits, true)
		wantFindings := []string{readOnly, ssrf}
		wantHypotheses := []string{readOnly}
		if !tc.suppress {
			wantFindings = append(wantFindings, traversal, traversalWrite, traversalDelete, cmdInjection, cmdEval, cmdArgInjection, sqlInjection)
			wantHypotheses = append(wantHypotheses, traversal, traversalWrite, traversalDelete, cmdInjection, cmdEval, cmdArgInjection)
		}
		var findings, hypotheses []string
		for _, f := range got.Findings {
			findings = append(findings, f.ID)
		}
		for _, h := range got.Hypotheses {
			hypotheses = append(hypotheses, h.RuleID)
		}
		slices.Sort(findings)
		slices.Sort(hypotheses)
		slices.Sort(wantFindings)
		slices.Sort(wantHypotheses)
		if !slices.Equal(findings, wantFindings) || !slices.Equal(hypotheses, wantHypotheses) || len(got.Inventory[0].InferredSinks) != len(hits) {
			t.Errorf("type %q (uncertain=%t): findings %v, hypotheses %v, sinks %v", tc.typ, tc.uncertain, findings, hypotheses, got.Inventory[0].InferredSinks)
		}
	}
}

func TestScalarFilteringPreservesOtherParametersAndOrdinals(t *testing.T) {
	handler := model.Location{Path: "app.py", StartLine: 1, EndLine: 8}
	tool := model.ToolFact{ToolID: "py:app.py:lookup", Name: "lookup", SourceLocation: &handler}
	hits := []opengrep.SinkMatch{
		{ToolID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-read", NormalizedCallee: "open", TaintedParameter: "id"},
		{ToolID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-read", NormalizedCallee: "open", TaintedParameter: "path"},
	}
	for i := range hits {
		hits[i].Span = model.Location{Path: handler.Path, StartLine: i + 2, EndLine: i + 2}
		hits[i].CallSpan = hits[i].Span
	}
	tool.Parameters = []model.Parameter{{Name: "id", DeclaredType: "int"}, {Name: "path", DeclaredType: "str"}}
	want := model.TaintSinkFingerprint(traversal, handler.Path, tool.Name, "path", "open", 2)
	got := Evaluate([]model.ToolFact{tool}, hits, true)
	if len(got.Findings) != 1 || len(got.Hypotheses) != 1 || got.Findings[0].Fingerprint != want || got.Hypotheses[0].Fingerprint != want {
		t.Fatalf("findings %+v, hypotheses %+v", got.Findings, got.Hypotheses)
	}
}

func TestStructuralHelperEvidence(t *testing.T) {
	handler := model.Location{Path: "s.py", StartLine: 1, EndLine: 3}
	tool := model.ToolFact{ToolID: "py:s.py:show", Name: "show", SourceLocation: &handler, Annotations: model.Annotations{ReadOnlyHint: new(true), DestructiveHint: new(false)}}
	loc := model.Location{Path: "helper.py", StartLine: 6, EndLine: 6}
	hit := opengrep.SinkMatch{ToolID: tool.ToolID, HandlerSpan: handler, Span: loc, CallSpan: loc, RuleID: "exec", NormalizedCallee: "run", CallChain: []string{"show()", "helper.py:act()", "run"}}
	r := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{hit}, false)
	if len(r.Findings) != 2 || len(r.Hypotheses) != 2 {
		t.Fatal(r)
	}
	for _, f := range r.Findings {
		ev := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "show() -> helper.py:act() -> run"}
		if !slices.Contains(f.Evidence, ev) || f.SurfaceID != tool.ToolID {
			t.Fatal(f)
		}
	}
}

func TestContractHypothesisSurfaceIDs(t *testing.T) {
	loc := model.Location{Path: "s.py", StartLine: 1, EndLine: 3}
	tool := model.ToolFact{ToolID: "py:s.py:act", Name: "act", SourceLocation: &loc, Annotations: model.Annotations{ReadOnlyHint: new(true), DestructiveHint: new(false), OpenWorldHint: new(false)}}
	hits := []opengrep.SinkMatch{
		{ToolID: tool.ToolID, HandlerSpan: loc, RuleID: "exec", Span: loc, CallSpan: loc},
		{ToolID: tool.ToolID, HandlerSpan: loc, RuleID: "network", Span: loc, CallSpan: loc},
	}
	for _, verify := range []bool{false, true} {
		r := Evaluate([]model.ToolFact{tool}, hits, verify)
		if len(r.Hypotheses) != 2 || len(r.Findings) != 3 {
			t.Fatal(r)
		}
		for _, h := range r.Hypotheses {
			if h.SurfaceID != tool.ToolID || h.ToolID != tool.ToolID || h.TaintedParameter != "" || (h.RuleID != readOnly && h.RuleID != destructive) {
				t.Fatal(h)
			}
		}
		for _, f := range r.Findings {
			want := model.NotRun
			if verify && f.ID == openWorld {
				want = model.NotApplicable
			}
			if f.DynamicStatus != want {
				t.Fatal(f)
			}
		}
	}
}
