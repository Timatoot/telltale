package opengrep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
)

func TestEmbeddedRulesValidAndSmokeScan(t *testing.T) {
	if _, err := exec.LookPath("opengrep"); err != nil {
		t.Skipf("opengrep not found in PATH: %v", err)
	}

	rulesFS, err := fs.Sub(assets, "rules")
	if err != nil {
		t.Fatalf("open embedded rules: %v", err)
	}

	stage := t.TempDir()
	rulesDir := filepath.Join(stage, "rules")
	if err := os.CopyFS(rulesDir, rulesFS); err != nil {
		t.Fatalf("stage embedded rules: %v", err)
	}

	var yamlFiles []string
	var hasPython, hasTypeScript bool
	err = fs.WalkDir(rulesFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		if !strings.HasSuffix(rel, ".yaml") {
			t.Errorf("unexpected non-YAML embedded rule file: %s", rel)
			return nil
		}
		if strings.HasPrefix(rel, "python/") {
			hasPython = true
		}
		if strings.HasPrefix(rel, "typescript/") {
			hasTypeScript = true
		}
		yamlFiles = append(yamlFiles, filepath.Join(rulesDir, filepath.FromSlash(rel)))
		return nil
	})
	if err != nil {
		t.Fatalf("walk embedded rules: %v", err)
	}
	slices.Sort(yamlFiles)
	if len(yamlFiles) == 0 || !hasPython || !hasTypeScript {
		t.Fatalf("expected embedded python and typescript YAML rules, got %d files (python=%v, typescript=%v)", len(yamlFiles), hasPython, hasTypeScript)
	}

	t.Run("validate embedded YAML offline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		repo := t.TempDir()
		tinyPython := filepath.Join(repo, "tiny.py")
		tinyTypeScript := filepath.Join(repo, "tiny.ts")
		for path, src := range map[string]string{
			tinyPython:     "x = 1\n",
			tinyTypeScript: "export const x = 1;\n",
		} {
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatalf("write tiny fixture %s: %v", path, err)
			}
		}

		scanArgs := []string{"scan", "--json", "--quiet", "--disable-nosem", "-j", "1"}
		help, err := exec.CommandContext(ctx, "opengrep", "scan", "--help").Output() //nolint:gosec // G204: fixed local opengrep help probe.
		if err == nil && bytes.Contains(help, []byte("--metrics")) {
			scanArgs = append(scanArgs, "--metrics=off")
		}

		for _, ruleFile := range yamlFiles {
			rel, err := filepath.Rel(rulesDir, ruleFile)
			if err != nil {
				t.Fatalf("relative rule path for %s: %v", ruleFile, err)
			}
			args := append(append([]string{}, scanArgs...), "--config", ruleFile, tinyPython, tinyTypeScript)
			cmd := exec.CommandContext(ctx, "opengrep", args...) //nolint:gosec // G204: fixed opengrep scan over staged embedded rule path and private temp fixtures.
			cmd.Dir = stage
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			runErr := cmd.Run()
			exitCode := 0
			if runErr != nil {
				var exitErr *exec.ExitError
				if !errors.As(runErr, &exitErr) {
					t.Fatalf("run opengrep scan for %s: %v\nstderr: %s", rel, runErr, stderr.String())
				}
				exitCode = exitErr.ExitCode()
			}
			if exitCode != 0 && exitCode != 1 {
				t.Fatalf("opengrep scan failed for %s with exit code %d\nstdout: %s\nstderr: %s", rel, exitCode, stdout.String(), stderr.String())
			}
			var report struct {
				Results []json.RawMessage `json:"results"`
				Errors  []struct {
					Level   string          `json:"level"`
					Type    json.RawMessage `json:"type"`
					Message string          `json:"message"`
				} `json:"errors"`
				Paths struct {
					Scanned []string `json:"scanned"`
				} `json:"paths"`
				SkippedRules []json.RawMessage `json:"skipped_rules"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode opengrep JSON for %s: %v\nstdout: %s\nstderr: %s", rel, err, stdout.String(), stderr.String())
			}
			if len(report.Errors) != 0 || len(report.SkippedRules) != 0 {
				t.Fatalf("opengrep reported rule/parse errors for %s: errors=%+v skipped_rules=%d\nstdout: %s", rel, report.Errors, len(report.SkippedRules), stdout.String())
			}
			if len(report.Paths.Scanned) == 0 {
				t.Fatalf("opengrep scanned no fixture files for %s\nstdout: %s\nstderr: %s", rel, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("smoke scan python and typescript", func(t *testing.T) {
		repo := t.TempDir()
		fixtures := map[string]string{
			"smoke.py": "def read_note(path: str) -> str:\n    with open(path) as f:\n        return f.read()\n",
			"smoke.ts": "import * as fs from \"node:fs\";\n\nexport function readNote(path: string): string {\n    return fs.readFileSync(path, \"utf8\");\n}\n",
		}
		for name, src := range fixtures {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		a := SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1, timeout: 30 * time.Second}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatalf("create snapshot: %v", err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})

		res, err := a.Analyze(t.Context(), snap)
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
				t.Fatalf("opengrep smoke scan failed with fatal rc=2: %v", err)
			}
			var fatalErr *FatalError
			if errors.As(err, &fatalErr) && fatalErr.ExitCode() == 2 {
				t.Fatalf("opengrep smoke scan returned fatal exit 2: %v", err)
			}
			t.Fatalf("opengrep smoke scan failed: %v", err)
		}
		if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("incomplete smoke scan: parse_errors=%v files_skipped=%v", res.ParseErrors, res.FilesSkipped)
		}
		for _, wantPath := range []string{"smoke.py", "smoke.ts"} {
			if !slices.ContainsFunc(res.Matches, func(m SinkMatch) bool {
				return m.RuleID == "fs-read" && m.Span.Path == wantPath
			}) {
				t.Fatalf("smoke scan missing expected fs-read match for %s; got %+v", wantPath, res.Matches)
			}
		}
	})
}
