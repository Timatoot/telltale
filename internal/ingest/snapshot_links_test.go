package ingest

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSnapshotSymlinkSelection(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "src/main.py", nil)
	for _, name := range []string{"CLAUDE.md", "logo.png", "deps.lock", "types.d.ts", "a.py", "b.ts", "models", "tsconfig.json"} {
		if err := repo.Symlink("src", name); err != nil {
			t.Fatal(err)
		}
	}
	want := []model.SkippedFile{
		{Path: "a.py", Reason: model.Symlink},
		{Path: "b.ts", Reason: model.Symlink},
		{Path: "models", Reason: model.Symlink},
		{Path: "tsconfig.json", Reason: model.Symlink},
	}
	if got := snapshot(t, repo).FilesSkipped; !slices.Equal(got, want) {
		t.Errorf("skips %v, want %v", got, want)
	}
	python := snapshotWithOptions(t, repo, Options{Languages: []string{model.LangPython}})
	want = slices.Delete(want, 1, 2)
	if !slices.Equal(python.FilesSkipped, want) {
		t.Errorf("Python skips %v, want %v", python.FilesSkipped, want)
	}
}

func TestSnapshotIgnoredDirectoriesAndLinks(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "examples/main.ts", nil)
	for _, name := range []string{
		"node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache", "tests", "test", "__tests__",
		"vendor", "bench", "benchmarks", "eval", "evals", "docs", "demos", "public",
		".codex", ".claude", ".cursor", ".github", ".vscode", ".idea",
	} {
		write(t, repo, "pkg/"+name+"/ignored.ts", nil)
		if err := repo.Symlink("examples", name); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.Symlink("missing.md", "CLAUDE.md"); err != nil {
		t.Fatal(err)
	}
	s := snapshot(t, repo)
	if !slices.Equal(s.Files, []string{"examples/main.ts"}) || len(s.FilesSkipped) != 0 {
		t.Fatalf("files %v, skips %v", s.Files, s.FilesSkipped)
	}
	var report model.ScanReport
	report.Coverage.FilesSkipped = s.FilesSkipped
	report.ApplyPolicy(model.Policy{Strict: true})
	if !report.Summary.CoverageComplete || report.Summary.AnalysisExitCode != 0 {
		t.Fatalf("strict summary %+v", report.Summary)
	}
}
