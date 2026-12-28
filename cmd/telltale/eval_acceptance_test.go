//go:build staticacceptance

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	evalpkg "github.com/Timatoot/telltale/internal/eval"
	"github.com/Timatoot/telltale/internal/verify"
)

func TestEvalSARIFSchema(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "report.sarif")
	cfgArgs := []string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull",
		"--sarif", sarifPath, "--no-color",
	}
	execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
		return evalpkg.Result{Report: evalStubReport()}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runEvalWith(cfgArgs, &stdout, &stderr, nil, execute)
	if code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	sarifData := readEvalTestFile(t, dir, "report.sarif")
	validateEvalSARIFSchema(t, sarifData)
}

func validateEvalSARIFSchema(t *testing.T, data []byte) {
	t.Helper()
	schema := filepath.Join("..", "..", "internal", "report", "testdata", "sarif-2.1.0.schema.json")
	if _, err := os.Stat(schema); err != nil {
		t.Fatalf("missing vendored SARIF schema: %v", err)
	}
	file, err := os.CreateTemp(t.TempDir(), "report-*.sarif")
	if err != nil {
		t.Fatal(err)
	}
	path := file.Name()
	if _, err := io.Copy(file, bytes.NewReader(data)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	validator, err := exec.LookPath("check-jsonschema")
	args := []string{"check-jsonschema", "--schemafile", schema, path}
	if err != nil {
		validator, err = exec.LookPath("uvx")
		args = []string{"uvx", "check-jsonschema", "--schemafile", schema, path}
	}
	if err != nil {
		t.Fatal("check-jsonschema is required for SARIF schema validation")
	}
	var output bytes.Buffer
	cmd := &exec.Cmd{Path: validator, Args: args, Stdout: &output, Stderr: &output}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start SARIF validator: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case err = <-done:
	case <-timer.C:
		_ = cmd.Process.Kill()
		waitErr := <-done
		t.Fatalf("SARIF validation timed out (%v): %s", waitErr, output.String())
	}
	if err != nil {
		t.Fatalf("SARIF validation failed: %v\n%s", err, output.String())
	}
}
