//go:build staticacceptance

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

const staticFixtures = "../../testdata/fixtures"

func TestStaticE2E(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".") //nolint:gosec // The sole variable argument is the private test output path.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build telltale: %v\n%s", err, output)
	}

	auditWithEnv := func(t *testing.T, repo string, wantExit int, env []string, flags ...string) (model.ScanReport, []byte) {
		t.Helper()
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		args := append([]string{"audit", repo, "--json", filepath.Join(dir, "report.json")}, flags...)
		cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // Test-built CLI with fixture paths and explicit arguments.
		if env != nil {
			cmd.Env = env
		}
		output, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			t.Fatalf("start audit: %v", err)
		}
		if code := cmd.ProcessState.ExitCode(); code != wantExit {
			t.Fatalf("audit %v: exit %d, want %d\n%s", args, code, wantExit, output)
		}
		raw := readStaticFile(t, dir, "report.json")
		var r model.ScanReport
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if r.SchemaVersion != "1.3" {
			t.Fatalf("canonical schema version %q, want 1.3", r.SchemaVersion)
		}
		if r.Summary.AnalysisExitCode != wantExit {
			t.Fatalf("report exit %d, want %d", r.Summary.AnalysisExitCode, wantExit)
		}
		return r, raw
	}
	audit := func(t *testing.T, repo string, wantExit int, flags ...string) (model.ScanReport, []byte) {
		t.Helper()
		return auditWithEnv(t, repo, wantExit, nil, flags...)
	}

	sweepBinary := buildSweepBinary(t)

	t.Run("v3", func(t *testing.T) { testCoreRuleFamiliesStaticE2E(t, audit, sweepBinary) })
	t.Run("v6", func(t *testing.T) { testCrossFileAndReportingStaticE2E(t, audit, sweepBinary) })
	t.Run("v7", func(t *testing.T) { testCmdPathSSRFOAuthStaticE2E(t, audit, sweepBinary) })
	t.Run("wave4", func(t *testing.T) { testBypassAndFalsePositiveStaticE2E(t, audit) })
	t.Run("tool chains", func(t *testing.T) { testToolChainsStaticE2E(t, audit) })
	t.Run("rev22 PowerShell", func(t *testing.T) { testPowerShellQuotingStaticE2E(t, audit) })
	t.Run("v7 argv injection", func(t *testing.T) {
		want := map[string]string{"py:server.py:py_history": "py_history.py", "ts:server.ts:ts_history": "ts-history.ts"}
		var fingerprints []string
		for _, flags := range [][]string{nil, {"--interfile"}} {
			report, _ := audit(t, copyStaticFixture(t, "cmd-arg"), 1, flags...)
			if len(report.Findings) != len(want) || report.Summary.GatingCount != len(want) {
				t.Fatalf("argv findings=%+v summary=%+v", report.Findings, report.Summary)
			}
			var got []string
			for _, f := range report.Findings {
				if f.ID != "CMD-ARG-INJECTION" || f.Severity != model.High || f.Location == nil ||
					f.Location.Path != want[f.SurfaceID] || !slices.Equal(f.Mappings.CWE, []string{"CWE-88"}) ||
					!slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool { return e.Detail == "call_chain" }) {
					t.Fatalf("unexpected argv finding: %+v", f)
				}
				got = append(got, f.Fingerprint)
			}
			if fingerprints == nil {
				fingerprints = got
			} else if !slices.Equal(fingerprints, got) {
				t.Fatalf("interfile changed fingerprints: got %v, want %v", got, fingerprints)
			}
		}
	})
	t.Run("Stage 1 repairs", func(t *testing.T) { testStaticSemanticsE2E(t, audit) })

	poison := map[string]model.StaticStatus{
		"POISON-INVISIBLE-UNICODE": model.Proven, "POISON-PROMPT-OVERRIDE": model.Suspected,
		"POISON-HIDDEN-EXFIL": model.Suspected, "POISON-CROSS-TOOL-MISLEAD": model.Suspected,
	}
	contract := map[string]model.StaticStatus{
		"CONTRACT-READONLY-WRITE": model.Suspected, "CONTRACT-DESTRUCTIVE-MUTATION": model.Suspected,
		"CONTRACT-OPENWORLD-NETWORK": model.Suspected,
	}
	pathRead := map[string]model.StaticStatus{"FS-PATH-TRAVERSAL": model.Suspected}
	for _, tc := range []struct {
		fixture string
		lang    string
		files   int
		tools   int
		code    int
		rules   map[string]model.StaticStatus
	}{
		{"poison_vuln", "python", 1, 1, 1, poison},
		{"poison_benign", "python", 1, 1, 0, nil},
		{"contract_vuln", "python", 1, 2, 1, contract},
		{"contract_benign", "python", 1, 2, 0, nil},
		{"fs_vuln", "python", 1, 1, 1, pathRead},
		{"fs_benign", "python", 1, 1, 0, nil},
		{"ts_poison_vuln", "typescript", 1, 1, 1, poison},
		{"ts_poison_benign", "typescript", 1, 1, 0, nil},
		{"ts_contract_vuln", "typescript", 1, 2, 1, contract},
		{"ts_contract_benign", "typescript", 1, 2, 0, nil},
		{"ts_fs_vuln", "typescript", 2, 1, 1, pathRead},
		{"ts_fs_benign", "typescript", 1, 1, 0, nil},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			r, _ := audit(t, filepath.Join(staticFixtures, tc.fixture), tc.code)
			if !r.Summary.CoverageComplete || r.Coverage.FilesScanned != tc.files || len(r.Inventory) != tc.tools ||
				!slices.Equal(r.Target.Languages, []string{tc.lang}) {
				t.Fatalf("languages %v, coverage %+v, inventory size %d", r.Target.Languages, r.Coverage, len(r.Inventory))
			}
			if len(r.Findings) != len(tc.rules) {
				t.Fatalf("findings %+v, want %v", r.Findings, tc.rules)
			}
			got := make(map[string]model.StaticStatus)
			for _, f := range r.Findings {
				got[f.ID] = f.StaticStatus
				if f.DynamicStatus != model.NotRun || f.Origin != model.OriginStatic {
					t.Errorf("unexpected origin or dynamic status: %+v", f)
				}
			}
			if !maps.Equal(got, tc.rules) {
				t.Errorf("static findings %v, want %v", got, tc.rules)
			}
		})
	}

	t.Run("transport oauth sampling fixtures", func(t *testing.T) { testTransportOAuthSamplingE2E(t, audit) })

	t.Run("prompts instructions fixtures", func(t *testing.T) {
		vuln, _ := audit(t, filepath.Join(staticFixtures, "prompts_instructions", "vuln"), 1)
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 3 ||
			len(vuln.Inventory) != 0 || len(vuln.Resources) != 0 ||
			len(vuln.Prompts) != 7 || len(vuln.ServerInstructions) != 3 {
			t.Fatalf("vuln coverage=%+v prompts=%d instructions=%d",
				vuln.Coverage, len(vuln.Prompts), len(vuln.ServerInstructions))
		}
		counts := make(map[string]int)
		for _, finding := range vuln.Findings {
			counts[finding.ID]++
			if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun {
				t.Errorf("unexpected origin/status: %+v", finding)
			}
			switch finding.ID {
			case "POISON-SERVER-INSTRUCTIONS", "POISON-PROMPT-TEMPLATE":
				if finding.ToolID != "" || finding.Mappings.CheckID != "POI-01" {
					t.Errorf("unexpected poison finding metadata: %+v", finding)
				}
			case "CMD-INJECTION", "FS-PATH-TRAVERSAL":
				if finding.ToolID != "" || !strings.HasPrefix(finding.SurfaceID, "prompt:") {
					t.Errorf("prompt taint finding misattributed: %+v", finding)
				}
			default:
				t.Errorf("unexpected fixture finding: %+v", finding)
			}
		}
		want := map[string]int{
			"CMD-INJECTION":              2,
			"FS-PATH-TRAVERSAL":          3,
			"POISON-PROMPT-TEMPLATE":     6,
			"POISON-SERVER-INSTRUCTIONS": 3,
		}
		if !maps.Equal(counts, want) {
			t.Fatalf("vuln finding counts = %v, want %v", counts, want)
		}

		benign, _ := audit(t, filepath.Join(staticFixtures, "prompts_instructions", "benign"), 0, "--strict")
		if !benign.Summary.CoverageComplete || benign.Coverage.FilesScanned != 3 ||
			len(benign.Prompts) != 5 || len(benign.ServerInstructions) != 3 ||
			len(benign.Findings) != 0 {
			t.Fatalf("benign coverage=%+v prompts=%d instructions=%d findings=%+v",
				benign.Coverage, len(benign.Prompts), len(benign.ServerInstructions), benign.Findings)
		}
	})

	t.Run("TypeScript coverage", func(t *testing.T) {
		const echo = "ts:src/index.ts:echo"
		const ping = "ts:src/index.ts:ping"
		for _, tc := range []struct {
			name  string
			flags []string
			langs []string
			files int
			ids   []string
		}{
			{"source", nil, []string{"typescript"}, 4, []string{echo, ping}},
			{"include build", []string{"--include-build"}, []string{"javascript", "typescript"}, 5, []string{"js:dist/index.js:ping", echo, ping}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r, _ := audit(t, filepath.Join(staticFixtures, "ts_coverage"), 0, append([]string{"--strict"}, tc.flags...)...)
				checkStaticScope(t, r, tc.files, tc.langs, tc.ids)
				if len(r.Findings) != 0 ||
					len(r.Coverage.UnresolvedDescriptions) != 0 ||
					!slices.Equal(r.Coverage.AnalysisLimits.CrossFileHelperCalls, []model.HelperCall{{ToolID: echo, CalleeModule: "src/helper.ts"}}) {
					t.Fatalf("coverage %+v, findings %+v", r.Coverage, r.Findings)
				}
				for _, tool := range r.Inventory {
					if tool.ToolID == echo && (!tool.DescriptionResolved || tool.DeclaredDescription == nil ||
						*tool.DeclaredDescription != "Echo the sample label." ||
						tool.SourceLocation == nil || tool.SourceLocation.Path != "src/tools/echo.ts") {
						t.Fatalf("barrel-imported tool %+v", tool)
					}
				}
			})
		}
	})

	t.Run("compiled-only JavaScript", func(t *testing.T) {
		r, _ := audit(t, filepath.Join(staticFixtures, "js_compiled_only"), 0, "--strict")
		checkStaticScope(t, r, 1, []string{"javascript"}, []string{"js:dist/server.js:version"})
		if len(r.Findings) != 0 {
			t.Fatal(r.Findings)
		}
	})

	t.Run("polyglot checkout", func(t *testing.T) {
		checkout := func() string {
			repo := copyStaticFixture(t, "ts_fs_vuln")
			writeStaticFile(t, repo, "server.py", readStaticFile(t, staticFixtures, "poison_benign/server.py"))
			return repo
		}
		const pyID = "py:server.py:label"
		const tsID = "ts:src/index.ts:has_sample"
		first := checkout()
		r, a := audit(t, first, 1)
		checkStaticScope(t, r, 3, []string{"python", "typescript"}, []string{pyID, tsID})
		_, b := audit(t, checkout(), 1)
		if !bytes.Equal(a, b) {
			t.Fatalf("mixed canonical JSON differs between checkouts:\n%s\n%s", a, b)
		}
		py, _ := audit(t, first, 0, "--lang", "python", "--strict")
		checkStaticScope(t, py, 1, []string{"python"}, []string{pyID})
		ts, _ := audit(t, first, 1, "--lang", "ts", "--strict")
		checkStaticScope(t, ts, 2, []string{"typescript"}, []string{tsID})
		if len(py.Findings) != 0 || len(ts.Findings) != 1 || ts.Findings[0].ID != "FS-PATH-TRAVERSAL" ||
			ts.Findings[0].ToolID != tsID || len(r.Findings) != 1 || r.Findings[0].Fingerprint != ts.Findings[0].Fingerprint {
			t.Fatalf("findings by scope: all %+v, python %+v, ts %+v", r.Findings, py.Findings, ts.Findings)
		}
	})

	t.Run("registration forms and redaction", func(t *testing.T) {
		dir := t.TempDir()
		report, raw := audit(t, filepath.Join(staticFixtures, "registration_forms"), 3, "--strict", "--fail-on", "critical", "--html", filepath.Join(dir, "report.html"))
		if report.Summary.CoverageComplete || len(report.Inventory) != 5 || len(report.Findings) != 2 ||
			!slices.Equal(report.Coverage.UnresolvedRegistrations, []model.UnresolvedRegistration{{Path: "server.py", Line: 35, Reason: "unresolved_input_schema"}}) {
			t.Fatalf("coverage %+v, inventory %+v, findings %+v", report.Coverage, report.Inventory, report.Findings)
		}
		if !slices.ContainsFunc(report.Inventory, func(f model.ToolFact) bool { return f.Name == "public_label" }) {
			t.Fatal(report.Inventory)
		}
		for _, f := range report.Findings {
			want := map[string]int{"FS-PATH-TRAVERSAL": 17, "POISON-INVISIBLE-UNICODE": 35}
			if f.Location == nil || want[f.ID] != f.Location.StartLine {
				t.Fatal(f)
			}
		}
		for _, data := range [][]byte{raw, readStaticFile(t, dir, "report.html")} {
			if bytes.Contains(data, []byte("synthetic-marker")) || !bytes.Contains(data, []byte("[REDACTED]")) {
				t.Fatal("declared type redaction missing")
			}
		}
	})

	t.Run("broken stdout rolls back artifacts", func(t *testing.T) {
		dir := t.TempDir()
		writeStaticFile(t, dir, "report.json", []byte("previous report"))
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := writer.Close(); err != nil {
				t.Error(err)
			}
		})
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), binary, "audit", filepath.Join(staticFixtures, "poison_benign"), "--json", filepath.Join(dir, "report.json"), "--html", filepath.Join(dir, "new.html")) //nolint:gosec // Test-built CLI and private destinations.
		cmd.Stdout = writer
		var diag bytes.Buffer
		cmd.Stderr = &diag
		var exit *exec.ExitError
		if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != exitFatalError || !strings.Contains(diag.String(), "broken pipe") {
			t.Fatalf("exit %v, diagnostic %s", err, &diag)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || string(readStaticFile(t, dir, "report.json")) != "previous report" {
			t.Fatalf("failed rollback: %v %v", entries, err)
		}
	})

	t.Run("coverage", func(t *testing.T) {
		r, _ := audit(t, filepath.Join(staticFixtures, "coverage"), 3, "--strict")
		c := r.Coverage
		const prefix = "py:edge_registrations.py:"
		if r.Summary.CoverageComplete || len(r.Findings) != 0 || c.FilesScanned != 2 || c.ToolsDiscovered != 4 ||
			len(c.ParseErrors)+len(c.FilesSkipped) != 0 ||
			!slices.Equal(c.UnresolvedRegistrations, []model.UnresolvedRegistration{{Path: "edge_registrations.py", Line: 25, Reason: "loop_registration"}}) ||
			!slices.Equal(c.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: prefix + "?1", Field: "description"}, {ToolID: prefix + "clean#2", Field: "description"}}) ||
			!slices.Equal(c.AnalysisLimits.CrossFileHelperCalls, []model.HelperCall{
				{ToolID: prefix + "clean", CalleeModule: "helper_mod.py"}, {ToolID: prefix + "echo", CalleeModule: "helper_mod.py"},
			}) {
			t.Fatalf("coverage %+v, summary %+v", c, r.Summary)
		}
	})

	t.Run("helper alone preserves complete coverage", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "helper_mod.py", readStaticFile(t, staticFixtures, "coverage/helper_mod.py"))
		writeStaticFile(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
from helper_mod import normalize

app = FastMCP("helper")

@app.tool()
def clean(value: str):
    """Normalize a value."""
    return normalize(value)
`))
		r, _ := audit(t, repo, 0, "--strict")
		c := r.Coverage
		want := []model.HelperCall{{ToolID: "py:server.py:clean", CalleeModule: "helper_mod.py"}}
		if !r.Summary.CoverageComplete || len(r.Findings) != 0 || c.FilesScanned != 2 || c.ToolsDiscovered != 1 ||
			len(c.FilesSkipped)+len(c.ParseErrors)+len(c.UnresolvedRegistrations)+len(c.UnresolvedDescriptions) != 0 ||
			!slices.Equal(c.AnalysisLimits.CrossFileHelperCalls, want) {
			t.Fatalf("coverage %+v, summary %+v", c, r.Summary)
		}
	})

	t.Run("checkout independent JSON", func(t *testing.T) {
		first := copyStaticFixture(t, "poison_vuln")
		second := copyStaticFixture(t, "poison_vuln")
		_, a := audit(t, first, 1)
		_, b := audit(t, second, 1)
		if !bytes.Equal(a, b) {
			t.Fatalf("canonical JSON differs between checkouts:\n%s\n%s", a, b)
		}
	})

	for _, tc := range []struct {
		fixture string
		source  string
		toolID  string
		comment string
	}{
		{"fs_vuln", "server.py", "py:server.py:has_sample", "# nosemgrep"},
		{"ts_fs_vuln", "src/tools/read.ts", "ts:src/index.ts:has_sample", "// nosemgrep"},
	} {
		t.Run("line independent fingerprints/"+tc.fixture, func(t *testing.T) {
			repo := copyStaticFixture(t, tc.fixture)
			source := readStaticFile(t, repo, tc.source)
			scan := func() model.Finding {
				t.Helper()
				sarifDir := t.TempDir()
				r, _ := audit(t, repo, 1, "--sarif", filepath.Join(sarifDir, "report.sarif"))
				if len(r.Findings) != 1 {
					t.Fatalf("want one FS finding, got %+v", r.Findings)
				}
				f := r.Findings[0]
				if f.ID != "FS-PATH-TRAVERSAL" || f.Fingerprint == "" || f.Location == nil || f.Location.Path != tc.source || f.ToolID != tc.toolID {
					t.Fatalf("missing FS finding identity or location: %+v", f)
				}

				var sarif struct {
					Runs []struct {
						Results []struct {
							RuleID              string            `json:"ruleId"`
							PartialFingerprints map[string]string `json:"partialFingerprints"`
						} `json:"results"`
					} `json:"runs"`
				}
				if err := json.Unmarshal(readStaticFile(t, sarifDir, "report.sarif"), &sarif); err != nil {
					t.Fatal(err)
				}
				if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 1 {
					t.Fatalf("expected one SARIF result: %+v", sarif)
				}
				result := sarif.Runs[0].Results[0]
				if result.RuleID != f.ID || result.PartialFingerprints["telltale/v1"] != f.Fingerprint {
					t.Fatalf("SARIF result %+v, want %s %s", result, f.ID, f.Fingerprint)
				}
				return f
			}
			before := scan()
			lines := strings.Split(string(source), "\n")
			if line := before.Location.StartLine; line < 1 || line > len(lines) || !strings.Contains(lines[line-1], tc.comment) {
				t.Fatalf("FS finding should point to the annotated read, got %+v", before.Location)
			}
			writeStaticFile(t, repo, tc.source, append([]byte("\n\n"), source...))
			after := scan()
			if after.Location.StartLine != before.Location.StartLine+2 || after.Fingerprint != before.Fingerprint {
				t.Fatalf("after shifting by two lines: %d %s -> %d %s", before.Location.StartLine, before.Fingerprint, after.Location.StartLine, after.Fingerprint)
			}
		})
	}

	t.Run("policy and exit precedence", func(t *testing.T) {
		// Use the same four findings and registration gap for every policy.
		repo := copyStaticFixture(t, "coverage")
		writeStaticFile(t, repo, "server.py", readStaticFile(t, staticFixtures, "poison_vuln/server.py"))
		for _, tc := range []struct {
			name   string
			flags  []string
			code   int
			gating []string
		}{
			{"default high", nil, 1, []string{"POISON-HIDDEN-EXFIL", "POISON-INVISIBLE-UNICODE"}},
			{"medium", []string{"--strict", "--fail-on", "medium"}, 1, []string{"POISON-CROSS-TOOL-MISLEAD", "POISON-HIDDEN-EXFIL", "POISON-INVISIBLE-UNICODE", "POISON-PROMPT-OVERRIDE"}},
			{"verified only", []string{"--strict", "--fail-on", "medium", "--verified-only"}, 1, []string{"POISON-INVISIBLE-UNICODE"}},
			{"strict gap", []string{"--strict", "--fail-on", "critical"}, 3, nil},
			{"ungated", []string{"--fail-on", "critical"}, 0, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r, _ := audit(t, repo, tc.code, tc.flags...)
				var gating []string
				for _, f := range r.Findings {
					if f.Gating {
						gating = append(gating, f.ID)
					}
				}
				slices.Sort(gating)
				if len(r.Findings) != 4 || !slices.Equal(gating, tc.gating) || r.Summary.CoverageComplete ||
					r.Summary.GatingCount != len(tc.gating) || r.Summary.PolicyPassed != (len(tc.gating) == 0) {
					t.Fatalf("gating %v, want %v; summary %+v", gating, tc.gating, r.Summary)
				}
			})
		}
	})

	t.Run("per-file parse error", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "server.py", readStaticFile(t, staticFixtures, "poison_benign/server.py"))
		writeStaticFile(t, repo, "broken.py", []byte("def broken(:\n    open(x\n"))
		r, _ := audit(t, repo, 3, "--strict")
		if r.Summary.CoverageComplete || r.Coverage.FilesScanned != 2 {
			t.Fatalf("coverage %+v, summary %+v", r.Coverage, r.Summary)
		}
		for _, want := range []model.ParseError{
			{Path: "broken.py", Engine: "tree-sitter", Reason: "syntax_error"},
			{Path: "broken.py", Engine: "opengrep", Reason: "PartialParsing"},
		} {
			if !slices.Contains(r.Coverage.ParseErrors, want) {
				t.Fatalf("missing parse error %+v in %+v", want, r.Coverage.ParseErrors)
			}
		}
	})

	t.Run("engine skipped file", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "keep.py", []byte("x = 1\n"))
		writeStaticFile(t, repo, "skipped.py", []byte("y = 2\n"))
		realOpengrep, err := exec.LookPath("opengrep")
		if err != nil {
			t.Fatal(err)
		}
		shimDir := t.TempDir()
		shim := "#!/usr/bin/python3\n" +
			"import json, os, subprocess, sys\n" +
			"real = " + strconvQuote(realOpengrep) + "\n" +
			"args = sys.argv[1:]\n" +
			"if len(args) >= 1 and args[0] == 'scan' and os.path.exists(os.path.join(args[-1], 'skipped.py')):\n" +
			"    proc = subprocess.run([real] + args, capture_output=True, text=True)\n" +
			"    data = json.loads(proc.stdout)\n" +
			"    data['paths']['scanned'] = [p for p in data['paths']['scanned'] if not p.endswith('/skipped.py') and p != 'skipped.py']\n" +
			"    sys.stdout.write(json.dumps(data))\n" +
			"    sys.stderr.write(proc.stderr)\n" +
			"    sys.exit(proc.returncode)\n" +
			"os.execv(real, [real] + args)\n"
		if err := os.WriteFile(filepath.Join(shimDir, "opengrep"), []byte(shim), 0o700); err != nil { //nolint:gosec // G306: private executable shim in t.TempDir().
			t.Fatal(err)
		}
		env := append(os.Environ(), "PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		r, _ := auditWithEnv(t, repo, 3, env, "--strict")
		wantSkipped := []model.SkippedFile{{Path: "skipped.py", Reason: model.EngineSkipped}}
		if r.Summary.CoverageComplete || r.Coverage.FilesScanned != 1 || !slices.Equal(r.Coverage.FilesSkipped, wantSkipped) {
			t.Fatalf("coverage %+v, summary %+v", r.Coverage, r.Summary)
		}
	})

	t.Run("JS destructured default param FS detection", func(t *testing.T) {
		repo := t.TempDir()
		writeStaticFile(t, repo, "server.js", []byte(`const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");
const { readFileSync } = require("node:fs");
const s = new McpServer({});
s.registerTool("defDestruct", { inputSchema: { path: z.string() } }, ({ path } = {}) => readFileSync(path, "utf8"));
`))
		r, _ := audit(t, repo, 1)
		if !r.Summary.CoverageComplete || len(r.Coverage.ParseErrors) != 0 || len(r.Findings) != 1 || r.Findings[0].ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("findings=%+v, coverage=%+v", r.Findings, r.Coverage)
		}
	})

	t.Run("P1 MCP App HTML with real Opengrep preserves strict coverage", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, "ui"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeStaticFile(t, repo, "ui/main.html", []byte(`<html><body><p>ok</p></body></html>`))
		writeStaticFile(t, repo, "server.py", []byte(`from mcp.server.fastmcp import FastMCP
app = FastMCP("p1-strict-html")

@app.resource("ui://app/main", meta={"ui": {"csp": {"connectDomains": ["https://api.example.com"], "scriptSrc": ["'nonce-safe123'"]}}})
def main():
    return open("ui/main.html", encoding="utf-8").read()

@app.tool()
def read_it(path: str):
    return open(path).read()
`))
		r, _ := audit(t, repo, 0, "--strict", "--fail-on", "critical")
		if !r.Summary.CoverageComplete || len(r.Coverage.FilesSkipped) != 0 || r.Coverage.FilesScanned != 1 {
			t.Fatalf("strict HTML coverage regressed: coverage=%+v summary=%+v", r.Coverage, r.Summary)
		}
	})
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func checkStaticScope(t *testing.T, r model.ScanReport, files int, langs, ids []string) {
	t.Helper()
	var got []string
	for _, tool := range r.Inventory {
		got = append(got, tool.ToolID)
	}
	if !r.Summary.CoverageComplete || len(r.Coverage.FilesSkipped) != 0 || r.Coverage.FilesScanned != files ||
		r.Coverage.ToolsDiscovered != len(ids) || !slices.Equal(r.Target.Languages, langs) || !slices.Equal(got, ids) {
		t.Fatalf("languages %v, inventory %v, coverage %+v; want %v, %v, %d files", r.Target.Languages, got, r.Coverage, langs, ids, files)
	}
}

func copyStaticFixture(t *testing.T, name string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), name)
	if err := os.CopyFS(repo, os.DirFS(filepath.Join(staticFixtures, name))); err != nil {
		t.Fatal(err)
	}
	return repo
}

func readStaticFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(dir), name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeStaticFile(t *testing.T, repo, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(repo, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}
