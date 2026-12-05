//go:build staticacceptance

package opengrep

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
)

func TestOpengrepIntegration(t *testing.T) {
	// An engine that falls back to a directory walk can still return all
	// matches after attempting Git. Observe the invocation independently.
	bin := t.TempDir()
	marker := filepath.Join(bin, "git-called")
	t.Setenv("GIT_CALL_MARKER", marker)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\n: > \"$GIT_CALL_MARKER\"\nexit 1\n"), 0o700); err != nil { //nolint:gosec // Private test executable.
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no Git invocation during preflight or analysis, marker stat: %v", err)
		}
	})
	a := analyzer(t)
	if _, err := a.Preflight(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Keep the hostile ignore file in the original fixture. If it disappears
	// this test would stop exercising the snapshot boundary.
	ignore, err := os.ReadFile("../../testdata/fixtures/opengrep/.semgrepignore")
	if err != nil || string(ignore) != "read.py\nts_nosem.ts\n" {
		t.Fatalf("fixture ignore file: %q, %v", ignore, err)
	}
	s := snapshot(t, a)
	if !slices.Equal(s.Files, []string{"benign.py", "read.py", "ts_nosem.ts"}) {
		t.Fatalf("unexpected snapshot manifest: %v", s.Files)
	}
	snapshotIgnore, err := s.Root().ReadFile(".semgrepignore")
	if err != nil || len(snapshotIgnore) != 0 {
		t.Fatalf("snapshot ignore file: %q, %v", snapshotIgnore, err)
	}
	source, err := s.Root().ReadFile("read.py")
	if err != nil || !bytes.Contains(source, []byte("open(path) as source:  # nosemgrep")) {
		t.Fatalf("missing inline suppression on fixture read: %v", err)
	}
	tsSource, err := s.Root().ReadFile("ts_nosem.ts")
	if err != nil || !bytes.Contains(tsSource, []byte("disk.readFileSync(args.path); // nosemgrep")) {
		t.Fatalf("missing inline suppression on TypeScript read: %v", err)
	}
	result, err := a.Analyze(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ParseErrors) != 0 || len(result.FilesSkipped) != 0 {
		t.Fatalf("incomplete scan: errors %v, skipped %v", result.ParseErrors, result.FilesSkipped)
	}
	sources := map[string][]byte{"read.py": source, "ts_nosem.ts": tsSource}
	ids := make(map[string][]string)
	for _, match := range result.Matches {
		src, ok := sources[match.Span.Path]
		if !ok {
			t.Fatalf("unexpected match in benign fixture: %+v", match)
		}
		if match.RuleID == "fs-read" {
			lines := bytes.Split(src, []byte("\n"))
			line := match.Span.StartLine
			if line < 1 || line > len(lines) || !bytes.Contains(lines[line-1], []byte("nosemgrep")) {
				t.Fatalf("fs-read did not point to the inline suppression: %+v", match)
			}
			if match.Span.Path == "ts_nosem.ts" && (match.TaintedParameter != "args" || len(match.TaintTrace) == 0) {
				t.Fatalf("ts_nosem.ts fs-read missing taint binding/trace: %+v", match)
			}
		}
		if match.IsTaintRule() && match.Span.Path == "read.py" {
			wantParam := "text"
			switch match.RuleID {
			case "fs-read", "fs-write-taint", "fs-delete-taint":
				wantParam = "path"
			}
			if match.TaintedParameter != wantParam || len(match.TaintTrace) == 0 {
				t.Fatalf("%s: expected a trace from %s, got %+v", match.RuleID, wantParam, match)
			}
		}
		ids[match.Span.Path] = append(ids[match.Span.Path], match.RuleID)
	}
	for path, want := range map[string][]string{
		"ts_nosem.ts": {"fs-read", "fs-write", "fs-overwrite", "fs-delete", "exec", "network"},
		"read.py": {
			"fs-read", "fs-write", "fs-write-taint", "fs-overwrite", "fs-delete", "fs-delete-taint", "exec", "network",
			"exec", "cmd-exec", "cmd-eval", "network", "ssrf-url", "sql-query",
			"exec", "network", "fs-overwrite", "fs-delete",
		},
	} {
		if !slices.Equal(ids[path], want) {
			t.Fatalf("%s matched rules in source order: %v, want %v", path, ids[path], want)
		}
	}

	t.Run("interfile", func(t *testing.T) {
		a := analyzer(t)
		repo := t.TempDir()
		for _, name := range interfileFixtures {
			data, err := assets.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, a.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		for _, enabled := range []bool{false, true} {
			a.Interfile = enabled
			if enabled {
				if _, err := a.Preflight(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			res, err := a.Analyze(t.Context(), snap)
			if err != nil || len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
				t.Fatalf("interfile=%v: errors %v, skipped %v, err %v", enabled, res.ParseErrors, res.FilesSkipped, err)
			}
			for _, ext := range []string{".py", ".ts"} {
				found := slices.ContainsFunc(res.Matches, func(m SinkMatch) bool {
					return m.RuleID == "fs-read" && m.Span.Path == "selftest_interfile_helper"+ext && len(m.TaintTrace) > 0 && m.TaintTrace[0].Path == "selftest_interfile_entry"+ext
				})
				if found != enabled {
					t.Fatalf("interfile=%v: unexpected %s flows in %+v", enabled, ext, res.Matches)
				}
			}
		}
	})

	t.Run("symlinked RunDir", func(t *testing.T) {
		realDir := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "run-link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		sa := SinkAnalyzer{RunDir: linkDir}
		t.Cleanup(func() {
			entries, err := os.ReadDir(realDir)
			if err != nil || len(entries) != 0 {
				t.Errorf("stage cleanup: %v, %v", entries, err)
			}
		})
		if _, err := sa.Preflight(t.Context()); err != nil {
			t.Fatal(err)
		}
		snap, err := ingest.CreateSnapshot(t.Context(), "../../testdata/fixtures/opengrep", linkDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		res, err := sa.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("incomplete scan: errors %v, skipped %v", res.ParseErrors, res.FilesSkipped)
		}
		if !reflect.DeepEqual(res.Matches, result.Matches) {
			t.Fatalf("matches under symlinked RunDir: %+v, want %+v", res.Matches, result.Matches)
		}
	})

	t.Run("target gitignore ignored", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.CopyFS(repo, os.DirFS("../../testdata/fixtures/opengrep")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("*.py\n*.ts\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ga := analyzer(t)
		if _, err := ga.Preflight(t.Context()); err != nil {
			t.Fatal(err)
		}
		snap, err := ingest.CreateSnapshot(t.Context(), repo, ga.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := snap.Close(); err != nil {
				t.Error(err)
			}
		})
		if _, err := snap.Root().Lstat(".gitignore"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("target .gitignore leaked into snapshot: %v", err)
		}
		res, err := ga.Analyze(t.Context(), snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ParseErrors) != 0 || len(res.FilesSkipped) != 0 {
			t.Fatalf("incomplete scan with .gitignore: errors %v, skipped %v", res.ParseErrors, res.FilesSkipped)
		}
		if !reflect.DeepEqual(res.Matches, result.Matches) {
			t.Fatalf("matches with .gitignore: %+v, want %+v", res.Matches, result.Matches)
		}
	})
}
