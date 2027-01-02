//go:build staticacceptance

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

func testCoreRuleFamiliesStaticE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte), sweepBinary string) {
	// Exact rule/surface pairs catch extra findings, duplicates and attribution drift.
	cases := map[string]map[string]string{
		"cmd":       {"launch": "CMD-INJECTION", "evaluate": "CMD-CODE-EVAL"},
		"fs_mut":    {"save": "FS-PATH-TRAVERSAL-WRITE", "remove": "FS-PATH-TRAVERSAL-DELETE"},
		"ssrf":      {"fetch_url": "SSRF-UNRESTRICTED-URL"},
		"sql":       {"lookup": "SQL-INJECTION"},
		"resources": {},
		"transport": {},
	}
	fixtureNames := map[string]map[string]string{
		"cmd":       {"vuln": "cmd_source_vuln", "benign": "cmd_source_benign"},
		"fs_mut":    {"vuln": "fs_mutation_source_vuln", "benign": "fs_mutation_source_benign"},
		"ssrf":      {"vuln": "ssrf_source_vuln", "benign": "ssrf_source_benign"},
		"sql":       {"vuln": "sql_source_vuln", "benign": "sql_source_benign"},
		"resources": {"vuln": "resources_source_vuln", "benign": "resources_source_benign"},
		"transport": {"vuln": "transport_auth_vuln", "benign": "transport_auth_benign"},
	}
	var fixtures []string
	scans := make(map[string]model.ScanReport)
	for _, family := range []string{"cmd", "fs_mut", "ssrf", "sql", "resources", "transport"} {
		for _, control := range []string{"vuln", "benign"} {
			fixture := fixtureNames[family][control]
			fixtures = append(fixtures, fixture)
			t.Run(fixture, func(t *testing.T) {
				want := make(map[string]string)
				if control == "vuln" {
					switch family {
					case "resources":
						want["res:py:server.py:file://{path}"] = "FS-PATH-TRAVERSAL"
						want["res:ts:src/index.ts:file://{+name}"] = "FS-PATH-TRAVERSAL"
						want["res:js:server.js:file://{+name}"] = "FS-PATH-TRAVERSAL"
					case "transport":
						// Transport surfaces can produce more than one rule; keys include rule IDs.
						want["transport:py:server.py:sse#1|TRANSPORT-UNAUTH-EXPOSED"] = "TRANSPORT-UNAUTH-EXPOSED"
						want["transport:py:server.py:sse#1|TRANSPORT-WILDCARD-CORS"] = "TRANSPORT-WILDCARD-CORS"
						want["transport:ts:src/index.ts:streamable_http#1|TRANSPORT-DNS-REBINDING"] = "TRANSPORT-DNS-REBINDING"
						want["transport:ts:src/index.ts:streamable_http#1|TRANSPORT-MISSING-AUTH"] = "TRANSPORT-MISSING-AUTH"
						want["transport:ts:src/index.ts:streamable_http#1|TRANSPORT-WILDCARD-CORS"] = "TRANSPORT-WILDCARD-CORS"
					default:
						for name, rule := range cases[family] {
							for _, prefix := range []string{"py:server.py:", "ts:src/index.ts:", "js:server.js:"} {
								want[prefix+name] = rule
							}
						}
					}
				}
				code := 0
				if control == "vuln" {
					code = 1
				}
				var wantGaps []model.UnresolvedRegistration
				if family == "transport" {
					line := 6
					if control == "benign" {
						line, code = 10, 3
					}
					wantGaps = []model.UnresolvedRegistration{{Path: "server.py", Line: line, Reason: "transport_without_surfaces"}}
				}
				scan, first := audit(t, copyStaticFixture(t, fixture), code, "--strict")
				scans[fixture] = scan
				_, second := audit(t, copyStaticFixture(t, fixture), code, "--strict")
				if !bytes.Equal(first, second) {
					t.Fatal("canonical JSON changed across checkout paths")
				}
				if scan.Summary.CoverageComplete != (len(wantGaps) == 0) ||
					!slices.Equal(scan.Coverage.UnresolvedRegistrations, wantGaps) ||
					len(scan.Coverage.ParseErrors)+len(scan.Coverage.FilesSkipped) != 0 {
					t.Fatalf("coverage: %+v", scan.Coverage)
				}
				files, tools := 3, len(cases[family])*3
				langs := []string{model.LangJavaScript, model.LangPython, model.LangTypeScript}
				if family == "ssrf" && control == "benign" {
					tools = 6
				}
				if family == "transport" {
					files = 2
					langs = []string{model.LangPython, model.LangTypeScript}
				}
				if scan.Coverage.FilesScanned != files || len(scan.Inventory) != tools ||
					scan.Coverage.ToolsDiscovered != tools || !slices.Equal(scan.Target.Languages, langs) {
					t.Fatalf("fixture not fully analyzed: languages=%v inventory=%d coverage=%+v", scan.Target.Languages, len(scan.Inventory), scan.Coverage)
				}
				got := make(map[string]string)
				fingerprints := make(map[string]bool)
				for _, f := range scan.Findings {
					key := f.SurfaceID
					if family == "transport" {
						key += "|" + f.ID
					}
					if _, duplicate := got[key]; duplicate || fingerprints[f.Fingerprint] || f.Fingerprint == "" {
						t.Fatalf("duplicate or missing identity: %+v", f)
					}
					got[key], fingerprints[f.Fingerprint] = f.ID, true
					if f.StaticStatus != model.Suspected || f.DynamicStatus != model.NotRun || f.Origin != model.OriginStatic {
						t.Fatalf("status: %+v", f)
					}
					if (family == "resources" || family == "transport") && f.ToolID != "" {
						t.Fatalf("non-tool attribution: %+v", f)
					}
				}
				if !maps.Equal(got, want) {
					t.Fatalf("findings %v, want %v", got, want)
				}
				if family == "resources" && (len(scan.Resources) != 3 || len(scan.Inventory) != 0) {
					t.Fatalf("resources: %+v", scan.Resources)
				}
				if family == "transport" && len(scan.Transports) != 2 {
					t.Fatalf("transports: %+v", scan.Transports)
				}
				if family != "transport" && len(scan.Transports) != 0 {
					t.Fatal("stdio fixture gained HTTP transports")
				}
			})
		}
	}
	fixtures = append(fixtures, "callchain_alias")
	t.Run("callchain_alias", func(t *testing.T) {
		var original []model.Finding
		for _, interfile := range []bool{false, true} {
			t.Run(strconv.FormatBool(interfile), func(t *testing.T) {
				flags := []string{"--strict"}
				if interfile {
					flags = append(flags, "--interfile")
				}
				scan, first := audit(t, copyStaticFixture(t, "callchain_alias"), 1, flags...)
				_, second := audit(t, copyStaticFixture(t, "callchain_alias"), 1, flags...)
				if !bytes.Equal(first, second) || scan.Tool.InterfileEnabled != interfile {
					t.Fatal("interfile mode or determinism mismatch")
				}
				if !scan.Summary.CoverageComplete || scan.Coverage.FilesScanned != 4 || len(scan.Inventory) != 4 || len(scan.Findings) != 2 {
					t.Fatalf("report: %+v", scan)
				}
				want := map[string]string{"py:server.py:delegate": "helper.py:launch", "ts:src/index.ts:delegate": "src/core/exec.ts:launch"}
				for _, f := range scan.Findings {
					helper, ok := want[f.SurfaceID]
					if !ok || f.ID != "CMD-INJECTION" {
						t.Fatalf("unexpected finding: %+v", f)
					}
					delete(want, f.SurfaceID)
					if !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
						return e.Source == model.SourceCallChain && e.Detail == "call_chain" && strings.Contains(e.RedactedExcerpt, helper)
					}) {
						t.Fatalf("missing call chain: %+v", f)
					}
				}
				if interfile {
					a, _ := json.Marshal(original)
					b, _ := json.Marshal(scan.Findings)
					if !bytes.Equal(a, b) {
						t.Fatalf("interfile changed/doubled findings:\n%s\n%s", a, b)
					}
				} else {
					original = scan.Findings
					scans["callchain_alias"] = scan
				}
			})
		}
	})
	t.Run("sweep", func(t *testing.T) { testCoreSweepReportParity(t, sweepBinary, fixtures, scans) })
}

func buildSweepBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale-sweep")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../telltale-sweep") //nolint:gosec // Test-owned executable output path.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build sweep: %v\n%s", err, out)
	}
	return binary
}

func testCoreSweepReportParity(t *testing.T, binary string, fixtures []string, scans map[string]model.ScanReport) {
	var paths []string
	for _, name := range fixtures {
		p, err := filepath.Abs(filepath.Join(staticFixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	manifest := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(manifest, []byte(strings.Join(paths, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var previous []byte
	for _, workers := range []string{"1", "4"} {
		dir := t.TempDir()
		aggregate := filepath.Join(dir, "sweep.json")
		reports := filepath.Join(dir, "reports")
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, binary, manifest, "--workers", workers, "--json", aggregate, "--out-dir", reports) //nolint:gosec // Test-built binary with fixture-only manifest.
		output, err := cmd.CombinedOutput()
		cancel()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || failure.ExitCode() != 1 {
			t.Fatalf("sweep: %v\n%s", err, output)
		}
		raw := readStaticFile(t, dir, "sweep.json")
		if previous != nil && !bytes.Equal(previous, raw) {
			t.Fatal("sweep changed with worker count")
		}
		previous = raw
		var result struct {
			Repositories []struct {
				Repository       string                 `json:"repository"`
				Counts           map[model.Severity]int `json:"counts_by_severity"`
				Unannotated      int                    `json:"unannotated_sinks"`
				Unresolved       int                    `json:"unresolved_registrations"`
				CoverageComplete bool                   `json:"coverage_complete"`
				Error            string                 `json:"error"`
				ReportFile       string                 `json:"report_file"`
			} `json:"repositories"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Repositories) != len(fixtures) {
			t.Fatalf("repositories: %+v", result)
		}
		seen := make(map[string]bool)
		lastHigh, lastMedium, lastSinks := int(^uint(0)>>1), int(^uint(0)>>1), int(^uint(0)>>1)
		for _, row := range result.Repositories {
			scan, ok := scans[row.Repository]
			if !ok || seen[row.Repository] || row.Error != "" || !maps.Equal(row.Counts, scan.Summary.CountsBySeverity) ||
				row.CoverageComplete != scan.Summary.CoverageComplete || row.Unresolved != len(scan.Coverage.UnresolvedRegistrations) {
				t.Fatalf("row: %+v", row)
			}
			seen[row.Repository] = true
			high, medium := row.Counts[model.High], row.Counts[model.Medium]
			if high > lastHigh || high == lastHigh && (medium > lastMedium || medium == lastMedium && row.Unannotated > lastSinks) {
				t.Fatal("severity ranking is not descending")
			}
			lastHigh, lastMedium, lastSinks = high, medium, row.Unannotated
			var saved model.ScanReport
			if err := json.Unmarshal(readStaticFile(t, reports, row.ReportFile), &saved); err != nil {
				t.Fatal(err)
			}
			// Sweep applies the default policy without strict coverage gating.
			if scan.Summary.AnalysisExitCode == 3 {
				scan.Summary.AnalysisExitCode = 0
			}
			a, _ := json.Marshal(scan)
			b, _ := json.Marshal(saved)
			if !bytes.Equal(a, b) || saved.SchemaVersion != "1.3" {
				t.Fatalf("per-repo report mismatch: %s", row.Repository)
			}
			if row.Repository == "cmd_source_benign" && row.Unannotated != 3 {
				t.Fatalf("missing benign argv reconnaissance: %+v", row)
			}
		}
		if result.Repositories[0].Repository != "cmd_source_vuln" {
			t.Fatal("unexpected top-ranked fixture")
		}
	}
}
