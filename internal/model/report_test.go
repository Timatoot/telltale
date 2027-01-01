package model

import (
	"slices"
	"testing"
)

func TestToolMetadataLocationAndFindingSurface(t *testing.T) {
	t.Parallel()
	src := Location{Path: "dispatch.py", StartLine: 20}
	decl := Location{Path: "listing.py", StartLine: 5}
	tool := ToolFact{SourceLocation: &src}
	if got := tool.MetadataLocation(); got != &src {
		t.Fatalf("MetadataLocation without declaration = %+v, want %+v", got, &src)
	}
	tool.DeclarationLocation = &decl
	if got := tool.MetadataLocation(); got != &decl {
		t.Fatalf("MetadataLocation with declaration = %+v, want %+v", got, &decl)
	}

	if got := (Finding{ToolID: "py:a.py:t"}).Surface(); got != "py:a.py:t" {
		t.Fatalf("Surface fallback = %q, want py:a.py:t", got)
	}
	if got := (Finding{ToolID: "py:a.py:t", SurfaceID: "res:py:a.py:doc://{x}"}).Surface(); got != "res:py:a.py:doc://{x}" {
		t.Fatalf("Surface explicit = %q, want res:py:a.py:doc://{x}", got)
	}
}

func TestScanReportSortAndUnattributedLeads(t *testing.T) {
	t.Parallel()
	r := ScanReport{
		Target: Target{Languages: []string{LangTypeScript, LangPython, LangJavaScript, LangPython}},
		Coverage: Coverage{
			FilesSkipped: []SkippedFile{
				{Path: "b.py", Reason: SizeCap},
				{Path: "a.py", Reason: Symlink},
				{Path: "a.py", Reason: Symlink},
			},
			UnresolvedRegistrations: []UnresolvedRegistration{
				{Path: "b.ts", Line: 10, Reason: "loop_registration"},
				{Path: "a.ts", Line: 2, Reason: "dynamic_listing"},
				{Path: "a.ts", Line: 2, Reason: "dynamic_listing"},
			},
			UnresolvedDescriptions: []UnresolvedDescription{
				{ToolID: "ts:b.ts:t", Field: "description"},
				{ToolID: "py:a.py:t", Field: "description"},
			},
			AnalysisLimits: AnalysisLimits{
				CrossFileHelperCalls: []HelperCall{
					{ToolID: "ts:b.ts:t", CalleeModule: "z"},
					{ToolID: "py:a.py:t", CalleeModule: "a"},
					{ToolID: "py:a.py:t", CalleeModule: "a"},
				},
			},
			RuntimeCoverage: &RuntimeCoverage{
				StaticOnlyTools:  []string{"z", "a", "a"},
				RuntimeOnlyTools: []string{"y", "b"},
				AmbiguousJoins:   []string{"dup2", "dup1", "dup1"},
			},
		},
		Inventory: []ToolFact{
			{
				ToolID: "ts:b.ts:z",
				Parameters: []Parameter{
					{Name: "z"},
					{Name: "a"},
				},
				InferredSinks: []Sink{
					{Category: "network", NormalizedCallee: "fetch", Span: Location{Path: "b.ts", StartLine: 9}},
					{Category: "exec", NormalizedCallee: "execSync", Span: Location{Path: "b.ts", StartLine: 2}},
				},
			},
			{ToolID: "py:a.py:a"},
		},
		Resources: []ResourceFact{
			{
				ResourceID: "res:ts:b.ts:r://{b}/{a}",
				Parameters: []string{"b", "a", "a"},
				InferredSinks: []Sink{
					{Category: "fs_read", NormalizedCallee: "readFile", Span: Location{Path: "b.ts", StartLine: 8}},
					{Category: "fs_read", NormalizedCallee: "open", Span: Location{Path: "a.py", StartLine: 3}},
				},
			},
			{ResourceID: "res:py:a.py:r://{x}"},
		},
		Transports: []TransportFact{
			{TransportID: "transport:ts:b.ts:sse:1", Kind: "sse"},
			{TransportID: "transport:py:a.py:sse:1", Kind: "sse"},
		},
		Findings: []Finding{
			{
				ID:          "TRANSPORT-MISSING-AUTH",
				Severity:    Medium,
				Fingerprint: "fp-med",
				Mappings:    Mappings{CWE: []string{"CWE-306", "CWE-284", "CWE-284"}},
				Evidence: []EvidenceItem{
					{Kind: EvidenceInferred, Source: SourceOpengrep, Detail: "z"},
					{Kind: EvidenceDeclared, Source: SourceTreeSitter, Detail: "a"},
				},
			},
			{
				ID:          "CMD-INJECTION",
				Severity:    High,
				Fingerprint: "fp-high-2",
			},
			{
				ID:          "CMD-INJECTION",
				Severity:    High,
				Fingerprint: "fp-high-1",
			},
			{
				ID:          "CUSTOM-CRITICAL",
				Severity:    Critical,
				Fingerprint: "fp-crit",
			},
		},
		UnattributedLeads: []UnattributedLead{
			{RuleID: "ssrf-url", Span: Location{Path: "b.py", StartLine: 5, StartColumn: 1}, TaintedParameter: "u"},
			{RuleID: "cmd-exec", Span: Location{Path: "a.py", StartLine: 2, StartColumn: 1}, TaintedParameter: "c"},
			{RuleID: "cmd-exec", Span: Location{Path: "a.py", StartLine: 2, StartColumn: 1}, TaintedParameter: "c"},
		},
	}

	r.Sort()

	if !slices.Equal(r.Target.Languages, []string{LangJavaScript, LangPython, LangTypeScript}) {
		t.Errorf("Languages = %v", r.Target.Languages)
	}
	if len(r.Coverage.FilesSkipped) != 3 || r.Coverage.FilesSkipped[0].Path != "a.py" || r.Coverage.FilesSkipped[2].Path != "b.py" {
		t.Errorf("FilesSkipped = %+v", r.Coverage.FilesSkipped)
	}
	if len(r.Coverage.UnresolvedRegistrations) != 3 || r.Coverage.UnresolvedRegistrations[0].Path != "a.ts" || r.Coverage.UnresolvedRegistrations[2].Path != "b.ts" {
		t.Errorf("UnresolvedRegistrations = %+v", r.Coverage.UnresolvedRegistrations)
	}
	if len(r.Coverage.AnalysisLimits.CrossFileHelperCalls) != 2 || r.Coverage.AnalysisLimits.CrossFileHelperCalls[0].CalleeModule != "a" || r.Coverage.AnalysisLimits.CrossFileHelperCalls[1].CalleeModule != "z" {
		t.Errorf("CrossFileHelperCalls = %+v", r.Coverage.AnalysisLimits.CrossFileHelperCalls)
	}
	if !slices.Equal(r.Coverage.StaticOnlyTools, []string{"a", "a", "z"}) ||
		!slices.Equal(r.Coverage.RuntimeOnlyTools, []string{"b", "y"}) ||
		!slices.Equal(r.Coverage.AmbiguousJoins, []string{"dup1", "dup1", "dup2"}) {
		t.Errorf("RuntimeCoverage = %+v", r.Coverage.RuntimeCoverage)
	}
	if r.Inventory[0].ToolID != "py:a.py:a" || r.Inventory[1].Parameters[0].Name != "a" || r.Inventory[1].InferredSinks[0].Category != "exec" {
		t.Errorf("Inventory = %+v", r.Inventory)
	}
	if r.Resources[0].ResourceID != "res:py:a.py:r://{x}" || !slices.Equal(r.Resources[1].Parameters, []string{"a", "a", "b"}) || r.Resources[1].InferredSinks[0].Span.Path != "a.py" {
		t.Errorf("Resources = %+v", r.Resources)
	}
	if r.Transports[0].TransportID != "transport:py:a.py:sse:1" {
		t.Errorf("Transports = %+v", r.Transports)
	}
	wantFPs := []string{"fp-crit", "fp-high-1", "fp-high-2", "fp-med"}
	var gotFPs []string
	for _, f := range r.Findings {
		gotFPs = append(gotFPs, f.Fingerprint)
	}
	if !slices.Equal(gotFPs, wantFPs) {
		t.Errorf("Findings order = %v, want %v", gotFPs, wantFPs)
	}
	if !slices.Equal(r.Findings[3].Mappings.CWE, []string{"CWE-284", "CWE-284", "CWE-306"}) {
		t.Errorf("CWEs = %v", r.Findings[3].Mappings.CWE)
	}
	if len(r.UnattributedLeads) != 3 || r.UnattributedLeads[0].RuleID != "cmd-exec" || r.UnattributedLeads[2].RuleID != "ssrf-url" {
		t.Errorf("UnattributedLeads = %+v", r.UnattributedLeads)
	}
}

func TestScanReportSortPromptsAndInstructions(t *testing.T) {
	t.Parallel()
	r := ScanReport{
		Prompts: []PromptFact{
			{
				PromptID: "prompt:ts:b.ts:z",
				Arguments: []PromptArgument{
					{Name: "z"},
					{Name: "a"},
					{Name: "a"},
				},
				InferredSinks: []Sink{
					{Category: "write", Span: Location{Path: "b.ts", StartLine: 9}},
					{Category: "read", Span: Location{Path: "b.ts", StartLine: 2}},
				},
			},
			{PromptID: "prompt:py:a.py:x"},
		},
		ServerInstructions: []InstructionFact{
			{InstructionID: "instr:ts:b.ts#1"},
			{InstructionID: "instr:py:a.py#2"},
			{InstructionID: "instr:py:a.py#1"},
		},
	}
	r.Sort()
	if len(r.Prompts) != 2 || r.Prompts[0].PromptID != "prompt:py:a.py:x" || r.Prompts[1].PromptID != "prompt:ts:b.ts:z" {
		t.Fatalf("Prompts = %+v", r.Prompts)
	}
	if len(r.Prompts[1].Arguments) != 3 || r.Prompts[1].Arguments[0].Name != "a" || r.Prompts[1].Arguments[1].Name != "a" || r.Prompts[1].Arguments[2].Name != "z" {
		t.Errorf("Prompt arguments = %+v", r.Prompts[1].Arguments)
	}
	if len(r.Prompts[1].InferredSinks) != 2 || r.Prompts[1].InferredSinks[0].Category != "read" || r.Prompts[1].InferredSinks[1].Category != "write" {
		t.Errorf("Prompt inferred sinks = %+v", r.Prompts[1].InferredSinks)
	}
	wantInstructions := []string{"instr:py:a.py#1", "instr:py:a.py#2", "instr:ts:b.ts#1"}
	for i, want := range wantInstructions {
		if r.ServerInstructions[i].InstructionID != want {
			t.Errorf("ServerInstructions[%d] = %q, want %q", i, r.ServerInstructions[i].InstructionID, want)
		}
	}
}

func TestPolicyZeroDefaultAndReapply(t *testing.T) {
	t.Parallel()
	r := ScanReport{
		Coverage: Coverage{
			RuntimeCoverage: &RuntimeCoverage{AmbiguousJoins: []string{"dup"}},
		},
		Findings: []Finding{
			{ID: "CMD-INJECTION", Severity: High, StaticStatus: Suspected, DynamicStatus: Inconclusive},
			{ID: "TRANSPORT-MISSING-AUTH", Severity: Medium, StaticStatus: Suspected, DynamicStatus: Skipped},
		},
	}
	// Zero Policy defaults FailOn to High; Verify=false ignores AmbiguousJoins and dynamic statuses for strict.
	r.ApplyPolicy(Policy{Strict: true})
	if r.Summary.GatingCount != 1 || r.Summary.AnalysisExitCode != 1 || !r.Findings[0].Gating || r.Findings[1].Gating || !r.Summary.CoverageComplete {
		t.Fatalf("zero Policy high gate: summary=%+v findings=%+v", r.Summary, r.Findings)
	}
	// Re-applying with Critical resets previously Gating=true findings to false.
	r.ApplyPolicy(Policy{FailOn: Critical, Strict: true})
	if r.Summary.GatingCount != 0 || r.Summary.AnalysisExitCode != 0 || r.Findings[0].Gating || r.Findings[1].Gating {
		t.Fatalf("reapply Critical: summary=%+v findings=%+v", r.Summary, r.Findings)
	}
}
