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
	validateV3FixtureSARIF(t, schema)
	validateV6FixtureSARIF(t, schema)
	validateV7FixtureSARIF(t, schema)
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
}

// Exercise the real CLI and engine, including resource and transport surfaces,
// against the same vendored offline schema used above.
func validateV3FixtureSARIF(t *testing.T, schema string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/telltale") //nolint:gosec // Private test executable.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	fixtures, err := filepath.Glob("../../testdata/fixtures/v3_*")
	if err != nil || len(fixtures) != 13 {
		t.Fatalf("v3 fixtures: %v, %v", fixtures, err)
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

// Validate CLI-generated SARIF for all v6 synthetic fixtures against the vendored offline schema.
func validateV6FixtureSARIF(t *testing.T, schema string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/telltale") //nolint:gosec // Private test executable.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	fixtures, err := filepath.Glob("../../testdata/fixtures/v6_*")
	if err != nil || len(fixtures) != 8 {
		t.Fatalf("v6 fixtures: %v, %v", fixtures, err)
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

// Validate CLI-generated SARIF for all v7 synthetic fixtures against the vendored offline schema.
func validateV7FixtureSARIF(t *testing.T, schema string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/telltale") //nolint:gosec // Private test executable.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	fixtures, err := filepath.Glob("../../testdata/fixtures/v7_*")
	if err != nil || len(fixtures) != 8 {
		t.Fatalf("v7 fixtures: %v, %v", fixtures, err)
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
