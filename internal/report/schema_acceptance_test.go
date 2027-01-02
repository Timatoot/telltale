//go:build staticacceptance

package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

// Exact OASIS Errata 01 bytes (the file declares JSON Schema Draft 4).
// https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
func TestSARIFSchema(t *testing.T) {
	const schema = "testdata/sarif-2.1.0.schema.json"
	const digest = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
	raw, err := os.ReadFile(schema)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != digest {
		t.Fatalf("official schema digest changed: %s", got)
	}
	validateFixtureSuiteSARIF(t, schema)
	r, snapshot := reporterFixture()
	// The astral character before the call distinguishes code points from UTF-16
	// units. The accented identifier inside the call also exercises its exclusive end.
	const tsFile = "src/tools/read.ts"
	const prefix = "const café = '🦊'; "
	const call = "read(entrée)"
	snapshot[tsFile] = &fstest.MapFile{Data: []byte("function sample(entrée: string) {\n" + prefix + call + ";\n}\n")}
	r.Coverage.ResourcesDiscovered, r.Coverage.TransportsDiscovered = 1, 1
	r.Findings = append(r.Findings,
		model.Finding{
			ID: "FS-PATH-TRAVERSAL", Title: "Path read", Fingerprint: "ts-fingerprint", ToolID: "ts:src/index.ts:sample",
			Severity: model.High, StaticStatus: model.Suspected, DynamicStatus: model.NotRun,
			Location: &model.Location{Path: tsFile, StartLine: 2, StartColumn: len(prefix) + 1, EndLine: 2, EndColumn: len(prefix+call) + 1},
		},
		model.Finding{
			ID: "FS-PATH-TRAVERSAL", Title: "Resource path read", Fingerprint: "z-resource-fingerprint",
			SurfaceID: "res:ts:src/tools/read.ts:file://{+path}",
			Severity:  model.High, StaticStatus: model.Suspected, DynamicStatus: model.NotRun,
			Location: &model.Location{Path: tsFile, StartLine: 2, StartColumn: len(prefix) + 1, EndLine: 2, EndColumn: len(prefix+call) + 1},
			Evidence: []model.EvidenceItem{{Kind: model.EvidenceInferred, Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "entry(path) -> src/tools/read.ts:sample(entrée) -> read"}},
		},
		model.Finding{
			ID: "TRANSPORT-WILDCARD-CORS", Title: "Wildcard CORS", Fingerprint: "transport-fingerprint",
			SurfaceID: "transport:ts:src/tools/read.ts:sse#1",
			Severity:  model.Medium, StaticStatus: model.Suspected, DynamicStatus: model.NotRun,
		},
	)
	data, err := RenderSARIF(&r, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	checkSARIFRegion(t, data)
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	var tsLocations []sarifLocation
	for _, result := range log.Runs[0].Results {
		if result.PartialFingerprints["telltale/v1"] == "ts-fingerprint" {
			tsLocations = result.Locations
		}
	}
	if len(tsLocations) != 1 || tsLocations[0].Physical.Artifact.URI != tsFile ||
		tsLocations[0].Physical.Region != (sarifRegion{2, 19, 2, 31}) {
		t.Fatalf("incorrect TypeScript SARIF location: %+v", tsLocations)
	}
	file := filepath.Join(t.TempDir(), "report.sarif")
	validate := func(data []byte) ([]byte, error) {
		t.Helper()
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		// All schema references are local fragments; the validator selects the
		// dialect from $schema and supplies its own metaschemas.
		cmd := exec.CommandContext(ctx, "check-jsonschema", "--schemafile", schema, file) //nolint:gosec // Fixed validator and private test artifact, explicit argv.
		return cmd.CombinedOutput()
	}
	if out, err := validate(data); err != nil {
		t.Fatalf("SARIF validation failed: %v\n%s", err, out)
	}
	invalid := bytes.Replace(data, []byte(`"level": "error"`), []byte(`"level": "invalid-level"`), 1)
	out, err := validate(invalid)
	var failure *exec.ExitError
	if !errors.As(err, &failure) || failure.ExitCode() != 1 || !bytes.Contains(out, []byte("invalid-level")) {
		t.Fatalf("validator did not diagnose invalid result level: %v\n%s", err, out)
	}
	probe := probeReportFixture()
	probeSARIF, err := RenderSARIF(&probe, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := validate(probeSARIF); err != nil {
		t.Fatalf("probe SARIF validation failed: %v\n%s", err, out)
	}
	telemetry, telemetrySnapshot := reporterFixture()
	reason := model.SeccompUnavailable
	telemetry.Findings[0].DynamicStatus = model.Skipped
	telemetry.Findings[0].DynamicReason = &reason
	telemetry.Findings[0].Evidence = []model.EvidenceItem{
		{Kind: model.EvidenceObserved, Source: model.SourceSeccomp, Detail: "payload=http://198.51.100.1/ syscall=connect dest=198.51.100.1:80"},
		{Kind: model.EvidenceObserved, Source: model.SourceSeccompGraft, Detail: "payload=http://198.51.100.42:8080/redirect syscall=connect dest=198.51.100.42:8080 graft=ssrf-redirect-302"},
		{Kind: model.EvidenceObserved, Source: model.SourceSandboxInotify, Detail: "boundary_claim=run_cmd_workspace_placeholder payload=../restricted/0123456789abcdef0123456789abcdef event=IN_OPEN mount=restricted name=0123456789abcdef0123456789abcdef"},
	}
	telemetrySARIF, err := RenderSARIF(&telemetry, testCanary, telemetrySnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := validate(telemetrySARIF); err != nil {
		t.Fatalf("telemetry SARIF validation failed: %v\n%s", err, out)
	}
	var telemetryLog sarifLog
	if err := json.Unmarshal(telemetrySARIF, &telemetryLog); err != nil {
		t.Fatal(err)
	}
	var checked bool
	for _, result := range telemetryLog.Runs[0].Results {
		if result.RuleID == "FS-PATH-TRAVERSAL" && result.Properties["dynamic_reason"] == "seccomp_unavailable" {
			checked = true
		}
	}
	if !checked {
		t.Fatalf("telemetry SARIF missing seccomp_unavailable dynamic reason: %s", telemetrySARIF)
	}
}

// Exercise the real CLI and engine across v3, v6, v7, wave4, and rev22 fixtures
// (including resources, transports, OAuth, and ENV-* findings) against the
// vendored offline SARIF 2.1.0 schema with a single CLI build.
func validateFixtureSuiteSARIF(t *testing.T, schema string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/telltale") //nolint:gosec // Private test executable.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	var fixtures []string
	seen := make(map[string]bool)
	for _, group := range []struct {
		names []string
		want  int
	}{
		{
			[]string{
				"callchain_alias",
				"cmd_source_benign",
				"cmd_source_vuln",
				"fs_mutation_source_benign",
				"fs_mutation_source_vuln",
				"resources_source_benign",
				"resources_source_vuln",
				"sql_source_benign",
				"sql_source_vuln",
				"ssrf_source_benign",
				"ssrf_source_vuln",
				"transport_auth_benign",
				"transport_auth_vuln",
			},
			13,
		},
		{
			[]string{
				"leads_non_mcp",
				"leads_partial",
				"routers_benign",
				"routers_vuln",
				"server_propagation_benign",
				"server_propagation_vuln",
				"ts_schemas_benign",
				"ts_schemas_vuln",
			},
			8,
		},
		{
			[]string{
				"cmd_arg_guards_benign",
				"cmd_arg_guards_vuln",
				"ssrf_redirect_benign",
				"ssrf_redirect_vuln",
				"transport_oauth_crossfile_benign",
				"transport_oauth_crossfile_vuln",
				"weak_path_guard_benign",
				"weak_path_guard_vuln",
			},
			8,
		},
		{
			[]string{
				"bypasses_cmd",
				"bypasses_eval_fs",
				"bypasses_extractor",
				"bypasses_sql_ssrf",
				"false_negative_benign",
				"false_negative_vuln",
				"false_positive_benign",
				"false_positive_transport_benign",
				"false_positive_transport_scoped",
			},
			9,
		},
		{
			[]string{
				"powershell_benign",
				"powershell_vuln",
			},
			2,
		},
	} {
		if len(group.names) != group.want {
			t.Fatalf("fixture group: got %d (%v), want %d", len(group.names), group.names, group.want)
		}
		for _, name := range group.names {
			if seen[name] {
				t.Fatalf("duplicate fixture %q", name)
			}
			seen[name] = true
			fixture := filepath.Join("../../testdata/fixtures", name)
			info, err := os.Stat(fixture)
			if err != nil || !info.IsDir() {
				t.Fatalf("fixture %s: missing directory (err=%v)", fixture, err)
			}
			fixtures = append(fixtures, fixture)
		}
	}
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "report.sarif")
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "audit", fixture, "--sarif", file) //nolint:gosec // Fixed CLI and local fixture paths.
			out, err := cmd.CombinedOutput()
			var failure *exec.ExitError
			if err != nil && (!errors.As(err, &failure) || failure.ExitCode() != 1) {
				t.Fatalf("audit: %v\n%s", err, out)
			}
			validate := exec.CommandContext(ctx, "check-jsonschema", "--schemafile", schema, file) //nolint:gosec // Offline vendored schema and private artifact.
			if out, err := validate.CombinedOutput(); err != nil {
				t.Fatalf("SARIF: %v\n%s", err, out)
			}
		})
	}
}
