package rules

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

func TestAdaptPkgFindingCatalogAndStatuses(t *testing.T) {
	meta := catalog["CMD-INJECTION"]
	if meta.title == "" {
		t.Fatal("missing CMD-INJECTION catalog entry")
	}

	t.Run("static deterministic catalog fallback", func(t *testing.T) {
		f := linttypes.Finding{
			RuleID:         "CMD-INJECTION",
			CheckID:        "CMD-01",
			Deterministic:  true,
			Surface:        "run",
			FieldPath:      "/properties/cmd",
			Line:           12,
			Detail:         "parameter reaches shell",
			Excerpt:        "subprocess.run(cmd, shell=True)",
			OWASP:          []string{"MCP05"},
			SpecRefs:       []string{"SEP-2243"},
			NormativeLevel: "MUST",
		}
		got := AdaptPkgFinding(f, PkgAdaptOptions{Path: "server.py"})
		if got.ID != "CMD-INJECTION" || got.Origin != model.OriginStatic ||
			got.StaticStatus != model.Proven || got.DynamicStatus != model.NotRun ||
			got.Confidence != model.ConfidenceHigh || got.Severity != model.High {
			t.Fatalf("unexpected status: %+v", got)
		}
		if got.Family != meta.family || got.Title != meta.title || got.Summary != meta.summary || got.Remediation != meta.remediation {
			t.Fatalf("catalog metadata not applied: %+v", got)
		}
		if !slices.Equal(got.Mappings.CWE, meta.cwe) || got.Mappings.CheckID != "CMD-01" ||
			!slices.Equal(got.Mappings.OWASP, []string{"MCP05"}) ||
			!slices.Equal(got.Mappings.SpecRefs, []string{"SEP-2243"}) {
			t.Fatalf("unexpected mappings: %+v", got.Mappings)
		}
		wantFP := model.Fingerprint("CMD-INJECTION", "server.py", "run", "/properties/cmd")
		if got.Fingerprint != wantFP {
			t.Fatalf("fingerprint = %q, want %q", got.Fingerprint, wantFP)
		}
		if got.ToolID != "run" || got.SurfaceID != "run" {
			t.Fatalf("unexpected identity: tool=%q surface=%q", got.ToolID, got.SurfaceID)
		}
		if got.Location == nil || *got.Location != (model.Location{Path: "server.py", StartLine: 12, StartColumn: 1, EndLine: 12, EndColumn: 1}) {
			t.Fatalf("unexpected location: %+v", got.Location)
		}
		if len(got.Evidence) != 1 {
			t.Fatalf("expected one synthesized evidence item, got %+v", got.Evidence)
		}
		wantEv := model.EvidenceItem{Kind: model.EvidenceObserved, Source: model.SourceCLI, Detail: "parameter reaches shell", RedactedExcerpt: "subprocess.run(cmd, shell=True)"}
		if got.Evidence[0] != wantEv {
			t.Fatalf("evidence = %+v, want %+v", got.Evidence[0], wantEv)
		}
		if got.NormativeLevel != model.NormativeMUST || got.Era != "" || got.DeprecationMilestone != "" {
			t.Fatalf("unexpected additive metadata: %+v", got)
		}
	})

	t.Run("explicit metadata takes precedence", func(t *testing.T) {
		src := linttypes.Finding{
			RuleID:         "CMD-INJECTION",
			CheckID:        "CMD-01",
			Severity:       linttypes.SeverityCritical,
			Deterministic:  false,
			Title:          "custom title",
			Summary:        "custom summary",
			Remediation:    "custom remediation",
			Surface:        "tool",
			FieldPath:      "/field",
			CWE:            []string{"CWE-999"},
			OWASP:          []string{"MCP09", "MCP01"},
			SpecRefs:       []string{"SEP-0002", "SEP-0001"},
			NormativeLevel: "SHOULD",
		}
		opts := PkgAdaptOptions{
			Path:                 "a.py",
			Origin:               model.OriginStatic,
			Family:               model.FamilyTransportSecurity,
			SurfaceID:            "surface:override",
			ToolID:               "tool:override",
			EvidenceSource:       model.SourceRawProbe,
			DeprecationMilestone: "SEP-2596/2027-03-30",
			Evidence:             []model.EvidenceItem{{Kind: model.EvidenceDeclared, Source: model.SourceCLI, Detail: "extra"}},
			Anchor:               "anchor",
			Fingerprint:          "precomputed",
		}
		got := AdaptPkgFinding(src, opts)
		if got.Title != "custom title" || got.Summary != "custom summary" || got.Remediation != "custom remediation" ||
			got.Severity != model.Critical || got.StaticStatus != model.Suspected ||
			got.Confidence != model.ConfidenceMedium || got.DynamicStatus != model.NotRun {
			t.Fatalf("explicit metadata lost: %+v", got)
		}
		if got.Family != meta.family {
			t.Fatalf("catalog family should win over fallback option: %+v", got.Family)
		}
		if !slices.Equal(got.Mappings.CWE, []string{"CWE-999"}) {
			t.Fatalf("explicit CWE lost: %+v", got.Mappings.CWE)
		}
		if got.SurfaceID != "surface:override" || got.ToolID != "tool:override" {
			t.Fatalf("surface overrides lost: tool=%q surface=%q", got.ToolID, got.SurfaceID)
		}
		if got.Fingerprint != "precomputed" || got.Origin != model.OriginStatic || got.Confidence != model.ConfidenceMedium {
			t.Fatalf("options lost: %+v", got)
		}
		if got.Location != nil {
			t.Fatalf("location should be nil when Line is unset: %+v", got.Location)
		}
		if len(got.Evidence) != 2 || got.Evidence[0].Source != model.SourceRawProbe || got.Evidence[1].Detail != "extra" {
			t.Fatalf("evidence source or append lost: %+v", got.Evidence)
		}
		if got.DeprecationMilestone != "SEP-2596/2027-03-30" || got.NormativeLevel != model.NormativeSHOULD {
			t.Fatalf("milestone/level lost: %+v", got)
		}
	})

	t.Run("catalog defaults for CWE when explicit CWE absent", func(t *testing.T) {
		got := AdaptPkgFinding(linttypes.Finding{RuleID: "SQL-INJECTION", Surface: "query"}, PkgAdaptOptions{})
		if !slices.Equal(got.Mappings.CWE, []string{"CWE-89"}) || got.Severity != model.High || got.Family != model.FamilySQLInjection {
			t.Fatalf("catalog defaults not applied: %+v", got)
		}
		// The returned CWE slice must be independent of catalog state.
		got.Mappings.CWE[0] = "CWE-000"
		again := AdaptPkgFinding(linttypes.Finding{RuleID: "SQL-INJECTION", Surface: "query"}, PkgAdaptOptions{})
		if again.Mappings.CWE[0] != "CWE-89" {
			t.Fatalf("catalog CWE slice leaked mutable state: %+v", again.Mappings.CWE)
		}
	})

	t.Run("unknown rule family fallback and evidence source inference", func(t *testing.T) {
		for _, tc := range []struct {
			id     string
			family model.Family
			source model.EvidenceSource
		}{
			{"SCHEMA-REMOTE-REF", model.FamilySchemaHygiene, model.SourceSchemaLint},
			{"SKILL-LETHAL-TRIFECTA", model.FamilySkillSecurity, model.SourceSkillAudit},
			{"APP-DOM-XSS-OR-POSTMESSAGE", model.FamilyAppSecurity, model.SourceAppAudit},
			{"EXT-05", model.FamilyExtensionSec, model.SourceAppAudit},
			{"CUSTOM-RULE", model.FamilyHTTPConformance, model.SourceCLI},
		} {
			got := AdaptPkgFinding(linttypes.Finding{
				RuleID: tc.id, CheckID: "CHK-01", Severity: linttypes.SeverityMedium,
				Deterministic: true, Surface: "surface", FieldPath: "/field", Detail: "detail", Excerpt: "excerpt",
			}, PkgAdaptOptions{Family: tc.family, Path: "file.txt"})
			if got.Family != tc.family || got.Severity != model.Medium || got.StaticStatus != model.Proven {
				t.Errorf("%s: unexpected finding: %+v", tc.id, got)
			}
			if len(got.Evidence) != 1 || got.Evidence[0].Source != tc.source {
				t.Errorf("%s: evidence source = %+v, want %s", tc.id, got.Evidence, tc.source)
			}
		}
	})

	t.Run("runtime origin", func(t *testing.T) {
		f := linttypes.Finding{
			RuleID:         "APP-DOM-XSS-OR-POSTMESSAGE",
			CheckID:        "EXT-05",
			Severity:       linttypes.SeverityHigh,
			Deterministic:  false,
			Surface:        "ui://app/main.html",
			FieldPath:      "script[0]",
			Line:           3,
			NormativeLevel: "SHOULD",
		}
		loc := model.Location{Path: "docs/app.html", StartLine: 5, EndLine: 5, StartColumn: 1, EndColumn: 9}
		got := AdaptPkgFinding(f, PkgAdaptOptions{
			Origin:               model.OriginRuntime,
			Endpoint:             "https://mcp.example.test/mcp",
			Era:                  model.Era20260728,
			SurfaceID:            "live-res:ui://app/main.html",
			Location:             &loc,
			Family:               model.FamilyAppSecurity,
			DeprecationMilestone: "SEP-2596/2027-03-30",
		})
		if got.Origin != model.OriginRuntime || got.StaticStatus != model.None || got.DynamicStatus != model.Confirmed ||
			got.Confidence != model.ConfidenceMedium {
			t.Fatalf("unexpected runtime status: %+v", got)
		}
		if got.SurfaceID != "live-res:ui://app/main.html" || got.ToolID != "" {
			t.Fatalf("unexpected runtime identity: tool=%q surface=%q", got.ToolID, got.SurfaceID)
		}
		if got.Location == nil || *got.Location != loc || got.Location == &loc {
			t.Fatalf("location was not a deterministic copy: %+v", got.Location)
		}
		wantFP := model.ProbeFingerprint(f.RuleID, "https://mcp.example.test/mcp", got.SurfaceID, "script[0]")
		if got.Fingerprint != wantFP {
			t.Fatalf("runtime fingerprint = %q, want %q", got.Fingerprint, wantFP)
		}
		if got.Era != model.Era20260728 || got.NormativeLevel != model.NormativeSHOULD ||
			got.DeprecationMilestone != "SEP-2596/2027-03-30" || got.Family != model.FamilyAppSecurity {
			t.Fatalf("runtime additive metadata lost: %+v", got)
		}
		if len(got.Evidence) != 1 || got.Evidence[0].Source != model.SourceAppAudit {
			t.Fatalf("unexpected runtime evidence: %+v", got.Evidence)
		}
	})

	t.Run("inputs are not aliased or mutated", func(t *testing.T) {
		f := linttypes.Finding{
			RuleID: "SCHEMA-REMOTE-REF", Surface: "tool", FieldPath: "/$ref",
			CWE: []string{"CWE-918"}, OWASP: []string{"MCP05"}, SpecRefs: []string{"SEP-2106"},
		}
		got := AdaptPkgFinding(f, PkgAdaptOptions{Path: "schema.json"})
		got.Mappings.CWE[0] = "CWE-000"
		got.Mappings.OWASP[0] = "MCP00"
		got.Mappings.SpecRefs[0] = "SEP-0000"
		if !slices.Equal(f.CWE, []string{"CWE-918"}) || !slices.Equal(f.OWASP, []string{"MCP05"}) || !slices.Equal(f.SpecRefs, []string{"SEP-2106"}) {
			t.Fatalf("input finding slices were mutated: %+v", f)
		}
	})
}

func TestAdaptPkgFindingsDeterministicOrder(t *testing.T) {
	inputs := []linttypes.Finding{
		{RuleID: "Z-LOW", Severity: linttypes.SeverityLow, Surface: "s"},
		{
			RuleID: "B-HIGH", Severity: linttypes.SeverityHigh, Deterministic: true, Surface: "s", FieldPath: "/b",
			CWE: []string{"CWE-2", "CWE-1"}, OWASP: []string{"MCP07", "MCP01"},
			SpecRefs: []string{"SEP-2", "RFC-1"}, Detail: "beta", Excerpt: "b",
		},
		{RuleID: "A-HIGH", Severity: linttypes.SeverityHigh, Deterministic: true, Surface: "s", FieldPath: "/z"},
		{RuleID: "A-HIGH", Severity: linttypes.SeverityHigh, Deterministic: true, Surface: "s", FieldPath: "/a"},
		{RuleID: "C-CRIT", Severity: linttypes.SeverityCritical, Surface: "s", Detail: "critical"},
		{RuleID: "D-MED", Severity: linttypes.SeverityMedium, Surface: "s", Detail: "medium"},
	}
	opts := PkgAdaptOptions{
		Path: "src/file.py",
		Evidence: []model.EvidenceItem{
			{Kind: model.EvidenceObserved, Source: model.SourceCLI, Detail: "zzz"},
			{Kind: model.EvidenceObserved, Source: model.SourceCLI, Detail: "aaa"},
		},
	}

	first := AdaptPkgFindings(slices.Clone(inputs), opts)
	if first == nil {
		t.Fatal("expected non-nil findings slice")
	}
	if empty := AdaptPkgFindings(nil, opts); empty == nil || len(empty) != 0 {
		t.Fatalf("empty input must return a non-nil empty slice: %#v", empty)
	}

	reversed := slices.Clone(inputs)
	slices.Reverse(reversed)
	second := AdaptPkgFindings(reversed, opts)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("order of input changed adapted output:\nfirst=%+v\nsecond=%+v", first, second)
	}

	rotated := append(slices.Clone(inputs[3:]), inputs[:3]...)
	if third := AdaptPkgFindings(rotated, opts); !reflect.DeepEqual(first, third) {
		t.Fatalf("rotation changed adapted output:\nfirst=%+v\nthird=%+v", first, third)
	}

	if len(first) != len(inputs) {
		t.Fatalf("got %d findings, want %d", len(first), len(inputs))
	}
	// Critical first, then high by ID and fingerprint, then medium, then low.
	if first[0].ID != "C-CRIT" || first[1].ID != "A-HIGH" || first[2].ID != "A-HIGH" ||
		first[3].ID != "B-HIGH" || first[4].ID != "D-MED" || first[5].ID != "Z-LOW" {
		t.Fatalf("unexpected finding order: %v", findingIDs(first))
	}
	if first[1].Fingerprint >= first[2].Fingerprint {
		t.Fatalf("same-severity identical IDs not ordered by fingerprint: %q >= %q", first[1].Fingerprint, first[2].Fingerprint)
	}

	b := first[3]
	if !slices.Equal(b.Mappings.CWE, []string{"CWE-1", "CWE-2"}) ||
		!slices.Equal(b.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(b.Mappings.SpecRefs, []string{"RFC-1", "SEP-2"}) {
		t.Fatalf("mappings were not sorted: %+v", b.Mappings)
	}
	if len(b.Evidence) < 3 || b.Evidence[0].Detail != "aaa" || b.Evidence[1].Detail != "beta" || b.Evidence[2].Detail != "zzz" {
		t.Fatalf("evidence was not sorted deterministically: %+v", b.Evidence)
	}

	// The adapter order matches model.ScanReport.Sort.
	report := model.ScanReport{Findings: slices.Clone(first)}
	report.Sort()
	if !reflect.DeepEqual(first, report.Findings) {
		t.Fatalf("adapter order differs from ScanReport.Sort:\nadapter=%+v\nreport=%+v", first, report.Findings)
	}
}

func TestAdaptPkgFingerprintStability(t *testing.T) {
	base := linttypes.Finding{
		RuleID: "SCHEMA-REMOTE-REF", CheckID: "SCH-01", Severity: linttypes.SeverityHigh,
		Deterministic: true, Title: "Remote schema reference", Summary: "summary", Remediation: "remediation",
		Surface: "lookup", FieldPath: "/properties/url/$ref", Line: 10,
		Detail: "detail", Excerpt: "excerpt",
	}
	opts := PkgAdaptOptions{Path: "server.ts", Family: model.FamilySchemaHygiene}

	first := AdaptPkgFinding(base, opts)
	if len(first.Fingerprint) != 64 || strings.Trim(first.Fingerprint, "0123456789abcdef") != "" {
		t.Fatalf("fingerprint is not lowercase SHA-256 hex: %q", first.Fingerprint)
	}
	if again := AdaptPkgFinding(base, opts); again.Fingerprint != first.Fingerprint {
		t.Fatalf("fingerprint changed across identical runs: %q != %q", first.Fingerprint, again.Fingerprint)
	}

	// Presentation and observation text must not affect identity, and a
	// field-path anchor keeps identity stable across line shifts.
	presentation := base
	presentation.Title = "changed title"
	presentation.Summary = "changed summary"
	presentation.Remediation = "changed remediation"
	presentation.Detail = "changed detail"
	presentation.Excerpt = "changed excerpt"
	presentation.Line = 99
	presentation.Severity = linttypes.SeverityCritical
	presentation.Deterministic = false
	if got := AdaptPkgFinding(presentation, opts); got.Fingerprint != first.Fingerprint {
		t.Fatalf("presentation fields changed fingerprint: %q != %q", got.Fingerprint, first.Fingerprint)
	}

	for name, mutate := range map[string]func(*linttypes.Finding, *PkgAdaptOptions){
		"rule ID":       func(f *linttypes.Finding, _ *PkgAdaptOptions) { f.RuleID = "SCHEMA-OTHER" },
		"path":          func(_ *linttypes.Finding, o *PkgAdaptOptions) { o.Path = "other.ts" },
		"surface":       func(f *linttypes.Finding, _ *PkgAdaptOptions) { f.Surface = "other" },
		"field path":    func(f *linttypes.Finding, _ *PkgAdaptOptions) { f.FieldPath = "/properties/other/$ref" },
		"surface ID":    func(_ *linttypes.Finding, o *PkgAdaptOptions) { o.SurfaceID = "surface:other" },
		"anchor option": func(_ *linttypes.Finding, o *PkgAdaptOptions) { o.Anchor = "other-anchor" },
	} {
		f, o := base, opts
		mutate(&f, &o)
		got := AdaptPkgFinding(f, o)
		if got.Fingerprint == first.Fingerprint {
			t.Errorf("%s change did not alter fingerprint", name)
		}
	}

	// Without a field path, the line is the only available anchor.
	lineOnly := base
	lineOnly.FieldPath = ""
	lineOnly.Line = 3
	lineFP := AdaptPkgFinding(lineOnly, opts).Fingerprint
	lineOnly.Line = 4
	if got := AdaptPkgFinding(lineOnly, opts).Fingerprint; got == lineFP {
		t.Fatal("line-only anchor did not change fingerprint")
	}
	if got := AdaptPkgFinding(lineOnly, opts); got.Fingerprint != model.Fingerprint("SCHEMA-REMOTE-REF", "server.ts", "lookup", "line:4") {
		t.Fatalf("unexpected line-only fingerprint: %q", got.Fingerprint)
	}

	// Runtime fingerprints match the probe fingerprint contract and exclude
	// ephemeral-looking text in presentation fields.
	runtimeFinding := base
	runtimeFinding.Surface = "server/discover"
	runtimeOpts := PkgAdaptOptions{Origin: model.OriginRuntime, Endpoint: "https://mcp.example.test/mcp", Era: model.Era20260728}
	runtimeFP := AdaptPkgFinding(runtimeFinding, runtimeOpts).Fingerprint
	if want := model.ProbeFingerprint("SCHEMA-REMOTE-REF", "https://mcp.example.test/mcp", "server/discover", "/properties/url/$ref"); runtimeFP != want {
		t.Fatalf("runtime fingerprint = %q, want %q", runtimeFP, want)
	}
	runtimeFinding.Title = "2026-12-26T12:00:00Z request-id=abc"
	if got := AdaptPkgFinding(runtimeFinding, runtimeOpts).Fingerprint; got != runtimeFP {
		t.Fatalf("runtime presentation metadata changed fingerprint: %q != %q", got, runtimeFP)
	}
	endpointChanged := runtimeOpts
	endpointChanged.Endpoint = "https://mcp.example.test/v2"
	if got := AdaptPkgFinding(runtimeFinding, endpointChanged).Fingerprint; got == runtimeFP {
		t.Fatal("endpoint change did not alter runtime fingerprint")
	}

	override := opts
	override.Fingerprint = "explicit-fingerprint"
	if got := AdaptPkgFinding(base, override); got.Fingerprint != "explicit-fingerprint" {
		t.Fatalf("explicit fingerprint override ignored: %q", got.Fingerprint)
	}
}

func TestPkgPackagesHaveNoInternalImports(t *testing.T) {
	root := filepath.Join("..", "..", "pkg")
	fset := token.NewFileSet()
	parsed := 0
	sawLintTypes := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		parsed++
		if file.Name.Name == "linttypes" {
			sawLintTypes = true
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("unquote import in %s: %w", path, err)
			}
			if importPath == "github.com/Timatoot/telltale/internal" ||
				strings.HasPrefix(importPath, "github.com/Timatoot/telltale/internal/") ||
				strings.Contains(importPath, "/internal/") {
				t.Errorf("%s imports internal package %q", path, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed == 0 {
		t.Fatal("no Go files found under pkg/")
	}
	if !sawLintTypes {
		t.Fatal("pkg/linttypes package was not found or parsed")
	}
}

func findingIDs(findings []model.Finding) []string {
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	return ids
}

func TestAdaptPkgFindingNonNilEmptyCWE(t *testing.T) {
	got := AdaptPkgFinding(linttypes.Finding{RuleID: "UNLISTED-RULE", Surface: "tool"}, PkgAdaptOptions{})
	if got.Mappings.CWE == nil || len(got.Mappings.CWE) != 0 {
		t.Fatalf("Mappings.CWE = %#v, want non-nil empty slice", got.Mappings.CWE)
	}
}
