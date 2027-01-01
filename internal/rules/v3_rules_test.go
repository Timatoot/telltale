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
		{"FS-WEAK-PATH-GUARD", model.Medium, []string{"CWE-22", "CWE-59"}},
		{"CMD-INJECTION", model.High, []string{"CWE-78"}},
		{"CMD-CODE-EVAL", model.High, []string{"CWE-94"}},
		{"CMD-ARG-INJECTION", model.High, []string{"CWE-88"}},
		{"SSRF-UNRESTRICTED-URL", model.High, []string{"CWE-918"}},
		{"SSRF-REDIRECT-BYPASS", model.High, []string{"CWE-918"}},
		{"SQL-INJECTION", model.High, []string{"CWE-89"}},
		{"ENV-DYNAMIC-LOOKUP", model.High, []string{"CWE-200"}},
		{"ENV-VARIABLE-EXPOSURE", model.High, []string{"CWE-200"}},
		{"SECRET-RETURN-LEAK", model.High, []string{"CWE-200", "CWE-532"}},
		{"TRANSPORT-UNAUTH-EXPOSED", model.High, []string{"CWE-306", "CWE-284"}},
		{"TRANSPORT-MISSING-AUTH", model.Medium, []string{"CWE-306"}},
		{"TRANSPORT-DNS-REBINDING", model.Medium, []string{"CWE-350", "CWE-346"}},
		{"TRANSPORT-WILDCARD-CORS", model.Medium, []string{"CWE-942"}},
		{"TRANSPORT-CORS-CREDENTIALS", model.High, []string{"CWE-942"}},
		{"TRANSPORT-OAUTH-OPEN-REDIRECT", model.High, []string{"CWE-601"}},
		{"TRANSPORT-OAUTH-INSECURE-CONFIG", model.Medium, []string{"CWE-319", "CWE-345"}},
		{"TRANSPORT-OAUTH-TOKEN-PASSTHROUGH", model.Medium, []string{"CWE-287"}},
		{"TRANSPORT-OAUTH-MISSING-AUDIENCE", model.High, []string{"CWE-346", "CWE-287"}},
		{"TRANSPORT-OAUTH-QUERY-TOKEN", model.Medium, []string{"CWE-598"}},
		{"TRANSPORT-AUTH-FAIL-OPEN-SECRET", model.High, []string{"CWE-306", "CWE-636"}},
		{"TRANSPORT-SHARED-SERVER-INSTANCE", model.High, []string{"CWE-362", "CWE-200"}},
		{"TRANSPORT-SESSION-ID-WEAK", model.Medium, []string{"CWE-330"}},
		{"TRANSPORT-WS-MISSING-ORIGIN", model.High, []string{"CWE-346"}},
		{"TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK", model.Medium, []string{"CWE-614", "CWE-1004"}},
		{"SAMPLING-CONTEXT-OVERSHARE", model.High, []string{"CWE-200"}},
		{"SAMPLING-CONTEXT-THISSERVER", model.Low, []string{"CWE-200"}},
		{"SAMPLING-SYSTEM-PROMPT-TAINT", model.High, []string{"CWE-74", "CWE-77"}},
		{"SAMPLING-UNBOUNDED-TOOL-LOOP", model.Medium, []string{"CWE-835", "CWE-400"}},
		{"SCHEMA-XMCP-HEADER-INVALID", model.Medium, []string{"CWE-113", "CWE-20"}},
		{"SCHEMA-XMCP-HEADER-SENSITIVE", model.High, []string{"CWE-532", "CWE-200"}},
		{"SCHEMA-REMOTE-REF", model.High, []string{"CWE-918", "CWE-611"}},
		{"SCHEMA-DOS-LIMIT", model.Medium, []string{"CWE-674", "CWE-400"}},
		{"SCHEMA-REDOS-PATTERN", model.High, []string{"CWE-1333"}},
		{"SCHEMA-URI-TEMPLATE-AMBIGUOUS", model.Medium, []string{"CWE-1333", "CWE-20"}},
		{"SCHEMA-HYGIENE-VIOLATION", model.Medium, []string{"CWE-20", "CWE-116"}},
		{"POISON-STATEFUL-RUG-PULL", model.High, []string{"CWE-345", "CWE-451"}},
		{"POISON-BEHAVIORAL-EXFIL", model.High, []string{"CWE-200", "CWE-74"}},
	}
	if len(catalog) != len(cases) {
		t.Fatalf("catalog contains %d rules, want %d", len(catalog), len(cases))
	}
	for _, tc := range cases {
		f, ok := FindingMetadata(tc.id)
		if !ok || f.ID != tc.id || f.Family == "" || f.Title == "" || f.Summary == "" || f.Remediation == "" ||
			f.Severity != tc.severity || !slices.Equal(f.Mappings.CWE, tc.cwes) {
			t.Errorf("%s: %+v", tc.id, f)
		}
		// Mutating returned CWE slice must not corrupt catalog state.
		f.Mappings.CWE[0] = "CWE-000"
		again, _ := FindingMetadata(tc.id)
		if !slices.Equal(again.Mappings.CWE, tc.cwes) {
			t.Fatalf("%s: FindingMetadata leaked mutable CWE slice", tc.id)
		}
	}
	if _, ok := FindingMetadata("UNKNOWN-RULE-ID"); ok {
		t.Fatal("FindingMetadata returned ok=true for unknown ID")
	}
}

func TestTaintSurfaceAttribution(t *testing.T) {
	handler := model.Location{Path: "server.ts", StartLine: 4, EndLine: 8}
	loc := model.Location{Path: "leaf.ts", StartLine: 10, EndLine: 10, StartColumn: 5, EndColumn: 11}
	tool := model.ToolFact{ToolID: "ts:server.ts:lookup", Name: "lookup", SourceLocation: &handler}
	resource := model.ResourceFact{ResourceID: "res:ts:server.ts:docs://{path}", Name: "docs", SourceLocation: &handler}
	for _, tc := range []struct{ sink, rule string }{
		{"fs-read", "FS-PATH-TRAVERSAL"}, {"fs-write-taint", "FS-PATH-TRAVERSAL-WRITE"}, {"fs-delete-taint", "FS-PATH-TRAVERSAL-DELETE"},
		{"fs-weak-guard", "FS-WEAK-PATH-GUARD"},
		{"cmd-exec", "CMD-INJECTION"}, {"cmd-powershell-exec", "CMD-INJECTION"}, {"cmd-eval", "CMD-CODE-EVAL"}, {"ssrf-url", "SSRF-UNRESTRICTED-URL"}, {"ssrf-redirect-bypass", "SSRF-REDIRECT-BYPASS"}, {"sql-query", "SQL-INJECTION"},
		{"cmd-arg-exec", "CMD-ARG-INJECTION"},
		{"env-dynamic-lookup", "ENV-DYNAMIC-LOOKUP"},
	} {
		t.Run(tc.sink, func(t *testing.T) {
			hit := opengrep.SinkMatch{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: tc.sink, NormalizedCallee: "sink", CallSpan: loc, Span: loc, TaintedParameter: "path",
				CallChain: []string{"entry(path)", "middle.ts:relay(p)", "leaf.ts:apply(v)", "sink"}}
			if tc.rule == cmdArgInjection {
				hit.BinaryHint = "git"
			}
			if tc.rule == weakPathGuard {
				hit.GuardReason = "lexical_only_no_realpath"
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
			staticOnly := tc.sink == "sql-query"
			for _, f := range result.Findings {
				name, status := resource.ResourceID, model.NotRun
				if staticOnly {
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
			if !staticOnly {
				if len(result.Hypotheses) != 2 {
					t.Fatal(result.Hypotheses)
				}
				for _, h := range result.Hypotheses {
					wantGuardReason := ""
					if tc.rule == weakPathGuard {
						wantGuardReason = "lexical_only_no_realpath"
					}
					wantSinkHint := ""
					if tc.rule == cmdEval {
						wantSinkHint = "sink"
					}
					if h.RuleID != tc.rule || h.TaintedParameter != "path" || h.GuardReason != wantGuardReason || h.BinaryHint != hit.BinaryHint || h.SinkHint != wantSinkHint ||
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
	for i, sink := range []string{"fs-read", "fs-write-taint", "fs-delete-taint", "cmd-exec", "cmd-eval", "cmd-arg-exec", "sql-query", "env-dynamic-lookup", "env-exposure", "ssrf-url", "ssrf-redirect-bypass", "fs-write"} {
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
		wantFindings := []string{readOnly, ssrf, ssrfRedirectBypass, envExposure}
		wantHypotheses := []string{readOnly, ssrf, ssrfRedirectBypass, envExposure}
		if !tc.suppress {
			wantFindings = append(wantFindings, traversal, traversalWrite, traversalDelete, cmdInjection, cmdEval, cmdArgInjection, sqlInjection, envDynamicLookup)
			wantHypotheses = append(wantHypotheses, traversal, traversalWrite, traversalDelete, cmdInjection, cmdEval, cmdArgInjection, envDynamicLookup)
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
		wantHypotheses := 2
		if verify {
			wantHypotheses = 3
		}
		if len(r.Hypotheses) != wantHypotheses || len(r.Findings) != 3 {
			t.Fatal(r)
		}
		for _, h := range r.Hypotheses {
			allowed := h.RuleID == readOnly || h.RuleID == destructive || (verify && h.RuleID == openWorld)
			if !allowed || h.SurfaceID != tool.ToolID || h.ToolID != tool.ToolID || h.TaintedParameter != "" {
				t.Fatal(h)
			}
		}
		for _, f := range r.Findings {
			if f.DynamicStatus != model.NotRun {
				t.Fatal(f)
			}
		}
	}
}

func TestWeakPathGuardOverlapDeduplication(t *testing.T) {
	handler := model.Location{Path: "server.ts", StartLine: 1, EndLine: 20}
	tool := model.ToolFact{
		ToolID: "ts:server.ts:read_and_check", Name: "read_and_check", SourceLocation: &handler,
		Parameters: []model.Parameter{
			{Name: "path", DeclaredType: "string"},
			{Name: "other", DeclaredType: "string"},
			{Name: "count", DeclaredType: "number"},
		},
	}
	res := model.ResourceFact{
		ResourceID: "res:ts:server.ts:file://{path}", Name: "files", SourceLocation: &handler,
		Parameters: []string{"path"},
	}
	readLoc := model.Location{Path: "server.ts", StartLine: 8, EndLine: 8, StartColumn: 5, EndColumn: 20}
	writeLoc := model.Location{Path: "server.ts", StartLine: 9, EndLine: 9, StartColumn: 5, EndColumn: 20}
	weakOverlapLoc := model.Location{Path: "server.ts", StartLine: 6, EndLine: 6, StartColumn: 5, EndColumn: 20}
	weakOtherLoc := model.Location{Path: "server.ts", StartLine: 12, EndLine: 12, StartColumn: 5, EndColumn: 20}
	weakScalarLoc := model.Location{Path: "server.ts", StartLine: 14, EndLine: 14, StartColumn: 5, EndColumn: 20}

	hits := []opengrep.SinkMatch{
		// Weak guard arrives BEFORE traversal to prove order independence.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "prefix_collision_no_sep", NormalizedCallee: "string.startsWith", Span: weakOverlapLoc, CallSpan: weakOverlapLoc, TaintedParameter: "path"},
		// Duplicate weak guard on the same (surface, param, reason, callee) must deduplicate evidence.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "prefix_collision_no_sep", NormalizedCallee: "string.startsWith", Span: model.Location{Path: "server.ts", StartLine: 7, EndLine: 7, StartColumn: 5, EndColumn: 20}, CallSpan: model.Location{Path: "server.ts", StartLine: 7, EndLine: 7, StartColumn: 5, EndColumn: 20}, TaintedParameter: "path"},
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-read", NormalizedCallee: "node:fs.readFileSync", Span: readLoc, CallSpan: readLoc, TaintedParameter: "path"},
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-write-taint", NormalizedCallee: "node:fs.writeFileSync", Span: writeLoc, CallSpan: writeLoc, TaintedParameter: "path"},
		// Standalone weak guard on a different parameter emits FS-WEAK-PATH-GUARD (medium, NotApplicable under --verify).
		// A second weak-guard reason on the same (CallSpan, param) merges evidence instead of colliding fingerprints.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "lexical_only_no_realpath", NormalizedCallee: "node:path.relative", Span: weakOtherLoc, CallSpan: weakOtherLoc, TaintedParameter: "other"},
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "uncanonicalized_join", NormalizedCallee: "node:path.relative", Span: weakOtherLoc, CallSpan: weakOtherLoc, TaintedParameter: "other"},
		// Scalar non-string parameter must suppress standalone FS-WEAK-PATH-GUARD.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "naive_dotdot_strip", NormalizedCallee: "string.replace", Span: weakScalarLoc, CallSpan: weakScalarLoc, TaintedParameter: "count"},
		// Resource overlap deduplication.
		{SurfaceID: res.ResourceID, HandlerSpan: handler, RuleID: "fs-weak-guard", GuardReason: "uncanonicalized_join", NormalizedCallee: "node:path.join", Span: weakOverlapLoc, CallSpan: weakOverlapLoc, TaintedParameter: "path"},
		{SurfaceID: res.ResourceID, HandlerSpan: handler, RuleID: "fs-read", NormalizedCallee: "node:fs.readFileSync", Span: readLoc, CallSpan: readLoc, TaintedParameter: "path"},
	}

	got := EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{res}, hits, true)
	reversed := slices.Clone(hits)
	slices.Reverse(reversed)
	gotRev := EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{res}, reversed, true)
	if !reflect.DeepEqual(got, gotRev) {
		t.Fatalf("input order changed overlap deduplication:\n%+v\nvs\n%+v", got, gotRev)
	}

	// Expected findings:
	// 1. tool FS-PATH-TRAVERSAL (with 1 weak_guard=prefix_collision_no_sep evidence)
	// 2. tool FS-PATH-TRAVERSAL-WRITE (with 1 weak_guard=prefix_collision_no_sep evidence)
	// 3. tool FS-WEAK-PATH-GUARD on "other" (medium, NotApplicable, weak_guard=lexical_only_no_realpath)
	// 4. resource FS-PATH-TRAVERSAL (with 1 weak_guard=uncanonicalized_join evidence)
	if len(got.Findings) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(got.Findings), got.Findings)
	}
	if len(got.Hypotheses) != 4 {
		t.Fatalf("expected 4 verification hypotheses (including standalone FS-WEAK-PATH-GUARD), got %+v", got.Hypotheses)
	}
	var weakGuardHypotheses []VerificationHypothesis
	for _, h := range got.Hypotheses {
		if h.RuleID == weakPathGuard {
			weakGuardHypotheses = append(weakGuardHypotheses, h)
		}
	}
	if len(weakGuardHypotheses) != 1 || weakGuardHypotheses[0].TaintedParameter != "other" ||
		weakGuardHypotheses[0].GuardReason != "lexical_only_no_realpath,uncanonicalized_join" ||
		weakGuardHypotheses[0].SurfaceID != tool.ToolID || weakGuardHypotheses[0].ToolID != tool.ToolID {
		t.Fatalf("unexpected weak-guard hypotheses: %+v", weakGuardHypotheses)
	}
	wantToolWeakEv := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=prefix_collision_no_sep", RedactedExcerpt: "string.startsWith"}
	wantResWeakEv := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=uncanonicalized_join", RedactedExcerpt: "node:path.join"}
	var sawStandalone bool
	for _, f := range got.Findings {
		switch {
		case f.SurfaceID == tool.ToolID && (f.ID == traversal || f.ID == traversalWrite):
			count := 0
			for _, ev := range f.Evidence {
				if ev == wantToolWeakEv {
					count++
				}
			}
			if count != 1 {
				t.Errorf("%s expected exactly 1 deduplicated weak_guard evidence, got %+v", f.ID, f.Evidence)
			}
		case f.SurfaceID == tool.ToolID && f.ID == weakPathGuard:
			sawStandalone = true
			if f.Severity != model.Medium || f.DynamicStatus != model.NotRun || !slices.Equal(f.Mappings.CWE, []string{"CWE-22", "CWE-59"}) {
				t.Errorf("unexpected standalone FS-WEAK-PATH-GUARD: %+v", f)
			}
			wantEv := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=lexical_only_no_realpath", RedactedExcerpt: "node:path.relative"}
			wantEv2 := model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=uncanonicalized_join", RedactedExcerpt: "node:path.relative"}
			if !slices.Contains(f.Evidence, wantEv) || !slices.Contains(f.Evidence, wantEv2) {
				t.Errorf("missing merged guard reason evidence on standalone finding: %+v", f.Evidence)
			}
		case f.SurfaceID == res.ResourceID && f.ID == traversal:
			if !slices.Contains(f.Evidence, wantResWeakEv) {
				t.Errorf("resource FS-PATH-TRAVERSAL missing weak_guard evidence: %+v", f.Evidence)
			}
		default:
			t.Errorf("unexpected finding: %+v", f)
		}
	}
	if !sawStandalone {
		t.Fatal("missing standalone FS-WEAK-PATH-GUARD finding on distinct parameter")
	}
}

func TestSSRFRedirectBypassDeduplication(t *testing.T) {
	handler := model.Location{Path: "server.py", StartLine: 1, EndLine: 25}
	tool := model.ToolFact{
		ToolID: "py:server.py:fetch", Name: "fetch", SourceLocation: &handler,
		Parameters: []model.Parameter{
			{Name: "url", DeclaredType: "str"},
			{Name: "other", DeclaredType: "str"},
		},
	}
	res := model.ResourceFact{
		ResourceID: "res:py:server.py:http://{url}", Name: "remote", SourceLocation: &handler,
		Parameters: []string{"url"},
	}
	guardedLoc := model.Location{Path: "server.py", StartLine: 8, EndLine: 8, StartColumn: 18, EndColumn: 21}
	unguardedLoc := model.Location{Path: "server.py", StartLine: 12, EndLine: 12, StartColumn: 18, EndColumn: 23}

	hits := []opengrep.SinkMatch{
		// Coincident ssrf-url and ssrf-redirect-bypass on the same (surface, span, param) must emit only SSRF-REDIRECT-BYPASS.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "ssrf-url", NormalizedCallee: "requests.get", Span: guardedLoc, CallSpan: guardedLoc, TaintedParameter: "url"},
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "ssrf-redirect-bypass", NormalizedCallee: "requests.get", Span: guardedLoc, CallSpan: guardedLoc, TaintedParameter: "url"},
		// Distinct span/param remains SSRF-UNRESTRICTED-URL with ordinal 1.
		{ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: handler, RuleID: "ssrf-url", NormalizedCallee: "requests.get", Span: unguardedLoc, CallSpan: unguardedLoc, TaintedParameter: "other"},
		// Resource deduplication.
		{SurfaceID: res.ResourceID, HandlerSpan: handler, RuleID: "ssrf-url", NormalizedCallee: "requests.get", Span: guardedLoc, CallSpan: guardedLoc, TaintedParameter: "url"},
		{SurfaceID: res.ResourceID, HandlerSpan: handler, RuleID: "ssrf-redirect-bypass", NormalizedCallee: "requests.get", Span: guardedLoc, CallSpan: guardedLoc, TaintedParameter: "url"},
	}

	got := EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{res}, hits, true)
	reversed := slices.Clone(hits)
	slices.Reverse(reversed)
	gotRev := EvaluateSurfaces([]model.ToolFact{tool}, []model.ResourceFact{res}, reversed, true)
	if !reflect.DeepEqual(got, gotRev) {
		t.Fatalf("input order changed SSRF deduplication:\n%+v\nvs\n%+v", got, gotRev)
	}
	if len(got.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got.Findings), got.Findings)
	}
	if len(got.Hypotheses) != 3 {
		t.Fatalf("expected 3 SSRF verification hypotheses, got %+v", got.Hypotheses)
	}
	wantOtherFP := model.TaintSinkFingerprint(ssrf, "server.py", tool.Name, "other", "requests.get", 1)
	var sawToolRedirect, sawToolUnrestricted, sawResRedirect bool
	for _, f := range got.Findings {
		if f.DynamicStatus != model.NotRun || f.Severity != model.High || !slices.Equal(f.Mappings.CWE, []string{"CWE-918"}) {
			t.Errorf("unexpected SSRF finding metadata: %+v", f)
		}
		switch {
		case f.SurfaceID == tool.ToolID && f.ID == ssrfRedirectBypass:
			sawToolRedirect = true
		case f.SurfaceID == tool.ToolID && f.ID == ssrf:
			sawToolUnrestricted = true
			if f.Fingerprint != wantOtherFP {
				t.Errorf("unexpected fingerprint %q, want %q", f.Fingerprint, wantOtherFP)
			}
		case f.SurfaceID == res.ResourceID && f.ID == ssrfRedirectBypass:
			sawResRedirect = true
		default:
			t.Errorf("unexpected finding: %+v", f)
		}
	}
	if !sawToolRedirect || !sawToolUnrestricted || !sawResRedirect {
		t.Fatalf("missing expected findings: toolRedirect=%v toolUnrestricted=%v resRedirect=%v", sawToolRedirect, sawToolUnrestricted, sawResRedirect)
	}
	// Suppressed coincident ssrf-url must also be excluded from Inventory InferredSinks.
	if len(got.Inventory) != 1 || len(got.Inventory[0].InferredSinks) != 2 {
		t.Fatalf("expected 2 inferred sinks (redirect-bypass + distinct ssrf-url), got %+v", got.Inventory)
	}
}
