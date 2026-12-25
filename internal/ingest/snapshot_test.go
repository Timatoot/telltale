package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

func tempRoot(t *testing.T) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func write(t *testing.T, r *os.Root, name string, data []byte) {
	t.Helper()
	if err := r.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, repo *os.Root) *Snapshot {
	t.Helper()
	s, err := CreateSnapshot(t.Context(), repo.Name(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func snapshotWithOptions(t *testing.T, repo *os.Root, opts Options) *Snapshot {
	t.Helper()
	opts.TempParent = t.TempDir()
	s, err := CreateSnapshotWithOptions(t.Context(), repo.Name(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestSnapshotCandidateLanguages(t *testing.T) {
	repo := tempRoot(t)
	byLanguage := map[string][]string{
		model.LangPython:     {"pkg/server.py"},
		model.LangTypeScript: {"pkg/a.cts", "pkg/a.mts", "pkg/a.ts", "pkg/a.tsx"},
		model.LangJavaScript: {"pkg/a.cjs", "pkg/a.jsx", "pkg/a.mjs", "pkg/server.min.js"},
	}
	var want []string
	for lang, paths := range byLanguage {
		for _, path := range paths {
			if got, ok := LanguageForPath(path); !ok || got != lang {
				t.Fatalf("LanguageForPath(%q) = %q, %v; want %q", path, got, ok, lang)
			}
			write(t, repo, path, []byte(path))
			want = append(want, path)
		}
	}
	for _, path := range []string{"a.d.ts", "pkg/a.d.mts", "a.d.cts", "pkg/.gitignore", ".semgrepignore", "tsconfig.json", "package.json"} {
		if lang, ok := LanguageForPath(path); ok || lang != "" {
			t.Fatalf("unexpected candidate %q (%q)", path, lang)
		}
		write(t, repo, path, []byte("*"))
	}
	for _, dir := range []string{".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache"} {
		write(t, repo, "pkg/"+dir+"/ignored.ts", nil)
		if err := repo.Symlink("ignored.ts", "pkg/"+dir+"/link"); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(want)
	s := snapshotWithOptions(t, repo, Options{})
	if !slices.Equal(s.Files, want) || !slices.Equal(s.Languages, []string{"javascript", "python", "typescript"}) || len(s.FilesSkipped) != 0 {
		t.Fatalf("languages %v, files %v, skips %v", s.Languages, s.Files, s.FilesSkipped)
	}
	for _, path := range want {
		got, err := s.Root().ReadFile(path)
		if err != nil || string(got) != path {
			t.Fatalf("snapshot copy %q = %q, %v", path, got, err)
		}
	}
}

func TestSnapshotExcludesTestSources(t *testing.T) {
	repo := tempRoot(t)
	excluded := []string{
		"tests/ignored.py", "test/ignored.ts", "__tests__/ignored.js", "src/tests/ignored.ts", "src/__tests__/ignored.js",
		"pkg/test/ignored.py", "test_server.py", "pkg/server_test.py",
		"foo.test.ts", "bar.spec.js", "pkg/view.test.tsx", "pkg/main.spec.mts",
		"pkg/main.test.cts", "pkg/view.spec.jsx", "pkg/main.test.mjs", "pkg/main.spec.cjs",
	}
	for _, name := range excluded {
		write(t, repo, name, nil)
	}
	write(t, repo, "oversize.spec.ts", make([]byte, maxFileBytes+1))
	write(t, repo, "src/tests/tsconfig.json", []byte(`{"compilerOptions":{"baseUrl":"."}}`))
	if err := repo.Symlink("ignored.py", "tests/link.py"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Tests/server.py", "attest.py", "contest.py", "latest.ts", "pkg/foo.TEST.ts", "pkg/foo.test.helper.ts",
		"pkg/foo.test.py", "pkg/test_server.ts", "pkg/test_server/server.py", "scripts/lint-mcp.ts", "scripts/server.py",
	}
	for _, name := range want {
		write(t, repo, name, nil)
	}
	s := snapshot(t, repo)
	if !slices.Equal(s.Files, want) || len(s.FilesSkipped)+len(s.TSConfigs) != 0 {
		t.Fatalf("files %v, want %v; skips %v; configs %v", s.Files, want, s.FilesSkipped, s.TSConfigs)
	}
	for _, name := range append(excluded, "oversize.spec.ts") {
		if _, err := s.Root().Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("excluded path %q in snapshot: %v", name, err)
		}
	}
}

func TestDeferredBuildDirectories(t *testing.T) {
	repo := tempRoot(t)
	files := []string{
		"dist/root.js", "packages/a/build/a.cjs", "packages/a/dist/a.js", "packages/a/out/a.mjs", "packages/a/src/a.ts",
		"packages/b/dist/b.js", "packages/c/dist/c.js", "packages/c/nested/out/c.js",
	}
	for _, path := range files {
		write(t, repo, path, nil)
	}
	for _, tc := range []struct {
		name string
		opts Options
		want []string
	}{
		{"default", Options{}, []string{"packages/a/src/a.ts", "packages/b/dist/b.js", "packages/c/dist/c.js", "packages/c/nested/out/c.js"}},
		{"include build", Options{IncludeBuild: true}, files},
		{"selected source", Options{Languages: []string{model.LangTypeScript}}, []string{"packages/a/src/a.ts"}},
		{"compiled only", Options{Languages: []string{model.LangJavaScript}}, []string{
			"dist/root.js", "packages/a/build/a.cjs", "packages/a/dist/a.js", "packages/a/out/a.mjs",
			"packages/b/dist/b.js", "packages/c/dist/c.js", "packages/c/nested/out/c.js",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := snapshotWithOptions(t, repo, tc.opts)
			if !slices.Equal(s.Files, tc.want) || len(s.FilesSkipped) != 0 {
				t.Fatalf("files %v, want %v; skips %v", s.Files, tc.want, s.FilesSkipped)
			}
		})
	}
}

func TestBuildDirectorySpecialEntries(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "src/index.ts", nil)
	if err := repo.Symlink("src", "dist"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(repo.Name(), "out"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []model.SkippedFile{{Path: "dist", Reason: model.Symlink}, {Path: "out", Reason: model.NonRegular}}
	for _, include := range []bool{false, true} {
		s := snapshotWithOptions(t, repo, Options{IncludeBuild: include})
		if !slices.Equal(s.FilesSkipped, want) || !slices.Equal(s.Files, []string{"src/index.ts"}) {
			t.Fatalf("include build %v: files %v, skips %v", include, s.Files, s.FilesSkipped)
		}
	}
}

func TestDeferredBuildAfterOversizedSource(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "src/index.ts", make([]byte, maxFileBytes+1))
	write(t, repo, "dist/index.js", nil)
	if err := repo.Link("src/index.ts", "dist/large.js"); err != nil {
		t.Fatal(err)
	}
	s := snapshotWithOptions(t, repo, Options{})
	want := []model.SkippedFile{{Path: "dist/large.js", Reason: model.SizeCap}, {Path: "src/index.ts", Reason: model.SizeCap}}
	if !slices.Equal(s.Files, []string{"dist/index.js"}) || !slices.Equal(s.Languages, []string{"javascript"}) || !slices.Equal(s.FilesSkipped, want) {
		t.Fatalf("languages %v, files %v, skips %v", s.Languages, s.Files, s.FilesSkipped)
	}
}

func TestCompiledOnlyNestedBuildDirs(t *testing.T) {
	repo := tempRoot(t)
	want := []string{
		"dist/build/plugin.js",
		"dist/index.js",
		"dist/out/formatter.js",
		"dist/sub/out/deep.js",
	}
	for _, path := range want {
		write(t, repo, path, []byte(path))
	}
	write(t, repo, "dist/node_modules/pkg/ignored.js", []byte("ignored"))
	s := snapshotWithOptions(t, repo, Options{})
	if !slices.Equal(s.Files, want) || len(s.FilesSkipped) != 0 {
		t.Fatalf("files %v, want %v; skips %v", s.Files, want, s.FilesSkipped)
	}
}

func TestSnapshotRejectsUnsupportedLanguages(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte("x = 1\n"))
	for _, lang := range []string{"ts", "go", "", "all"} {
		parent := t.TempDir()
		s, err := CreateSnapshotWithOptions(t.Context(), repo.Name(), Options{
			Languages:  []string{lang},
			TempParent: parent,
		})
		if err == nil || s != nil || !strings.Contains(err.Error(), "unsupported language") {
			if s != nil {
				_ = s.Close()
			}
			t.Fatalf("Options{Languages: %q} got (%v, %v), want unsupported language error", lang, s, err)
		}
		entries, err := os.ReadDir(parent)
		if err != nil || len(entries) != 0 {
			t.Fatalf("tempParent %q not empty after error: %v, %v", parent, entries, err)
		}
	}
}

func TestIgnoreDirectoriesWalkedAndFilesSkipped(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, ".gitignore/hidden.py", []byte("py"))
	write(t, repo, "pkg/.semgrepignore/hidden.ts", []byte("ts"))
	write(t, repo, "other/.gitignore", []byte("*"))
	write(t, repo, "other/.semgrepignore", []byte("*"))
	if err := repo.Mkdir("sub", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("../other/.gitignore", "sub/.gitignore"); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("../other/.semgrepignore", "sub/.semgrepignore"); err != nil {
		t.Fatal(err)
	}

	s := snapshotWithOptions(t, repo, Options{})
	want := []string{".gitignore/hidden.py", "pkg/.semgrepignore/hidden.ts"}
	if !slices.Equal(s.Files, want) || len(s.FilesSkipped) != 0 {
		t.Fatalf("files %v, want %v; skips %v", s.Files, want, s.FilesSkipped)
	}

	rootIgnoreRepo := tempRoot(t)
	write(t, rootIgnoreRepo, ".semgrepignore/hidden.py", []byte("py"))
	parent := t.TempDir()
	if bad, err := CreateSnapshotWithOptions(t.Context(), rootIgnoreRepo.Name(), Options{TempParent: parent}); err == nil {
		_ = bad.Close()
		t.Fatal("expected root .semgrepignore directory to fail closed")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("tempParent %q not cleaned up after root .semgrepignore dir failure: %v, %v", parent, entries, err)
	}
}

func TestSnapshotContentsAndClose(t *testing.T) {
	repo := tempRoot(t)
	files := map[string][]byte{
		"pkg/source.py": []byte("\xef\xbb\xbf# nosemgrep\r\n\x00\xff\r\n"),
		"pkg.py":        bytes.Repeat([]byte("a"), 1<<20),
	}
	for name, data := range files {
		write(t, repo, name, data)
	}
	for _, name := range []string{".git/hook.py", "pkg/.git/private.py", ".gitignore", ".semgrepignore", "pkg/.semgrepignore", "README"} {
		write(t, repo, name, []byte("*"))
	}

	parent := filepath.Join(repo.Name(), "scratch")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := CreateSnapshot(t.Context(), repo.Name(), parent)
	if err != nil {
		t.Fatal(err)
	}
	path := s.Root().Name()
	if filepath.Dir(path) != parent {
		t.Fatalf("unexpected snapshot parent for %q", path)
	}
	info, err := s.Root().Stat(".")
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("snapshot permissions: %v, %v", info, err)
	}
	if want := []string{"pkg.py", "pkg/source.py"}; !slices.Equal(s.Files, want) || len(s.FilesSkipped) != 0 {
		t.Fatalf("unexpected manifest: %v, skips %v", s.Files, s.FilesSkipped)
	}
	var contents []string
	err = fs.WalkDir(s.Root().FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		contents = append(contents, name)
		return err
	})
	if err != nil || !slices.Equal(contents, []string{".", ".semgrepignore", "pkg", "pkg/source.py", "pkg.py"}) {
		t.Fatalf("unexpected snapshot tree: %v, %v", contents, err)
	}
	ignore, err := s.Root().ReadFile(".semgrepignore")
	if err != nil || len(ignore) != 0 {
		t.Fatalf("snapshot ignore contents = %q, %v", ignore, err)
	}
	for name, want := range files {
		write(t, repo, name, []byte("changed after ingest"))
		got, err := s.Root().ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("snapshot bytes differ for %q: %v", name, err)
		}
		for _, path := range []string{name, filepath.Join(path, name)} {
			if rel, ok := s.RepoRelPath(path); !ok || rel != name {
				t.Fatalf("map %q = %q, %v", path, rel, ok)
			}
		}
	}
	for _, unknown := range []string{".semgrepignore", "missing.py", "../pkg.py", filepath.Join(repo.Name(), "pkg.py")} {
		if rel, ok := s.RepoRelPath(unknown); ok {
			t.Fatalf("unexpected mapping %q for %q", rel, unknown)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("snapshot cleanup: %v, %v", entries, err)
	}
}

func TestSpecialEntries(t *testing.T) {
	repo := tempRoot(t)
	for name, target := range map[string]string{"a": "b", "b": "a", "outside.py": "/etc/passwd"} {
		if err := repo.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(repo.Name(), "pipe.py"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(repo.Name(), "sock")
	sock, err := net.Listen("unix", sockPath)
	if errors.Is(err, syscall.EPERM) {
		// Some test sandboxes forbid socket() but permit a real filesystem socket inode.
		err = syscall.Mknod(sockPath, syscall.S_IFSOCK|0o600, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	if sock != nil {
		defer func() { _ = sock.Close() }()
	}
	s := snapshot(t, repo)
	want := []model.SkippedFile{
		{Path: "a", Reason: model.Symlink}, {Path: "b", Reason: model.Symlink},
		{Path: "outside.py", Reason: model.Symlink}, {Path: "pipe.py", Reason: model.NonRegular},
		{Path: "sock", Reason: model.NonRegular},
	}
	if len(s.Files) != 0 || !slices.Equal(want, s.FilesSkipped) {
		t.Fatalf("files %v, skips %v", s.Files, s.FilesSkipped)
	}
	for _, mode := range []fs.FileMode{fs.ModeDevice, fs.ModeDevice | fs.ModeCharDevice} {
		if reason := typeReason(mode); reason != model.NonRegular {
			t.Fatalf("device %v classified as %q", mode, reason)
		}
	}
}

func TestSubstitutionAfterLstat(t *testing.T) {
	for _, kind := range []string{"link", "fifo", "different regular file"} {
		t.Run(kind, func(t *testing.T) {
			repo := tempRoot(t)
			const name = "source.py"
			write(t, repo, name, []byte("original"))
			write(t, repo, "other", []byte("substituted"))
			dir, err := repo.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			before, err := repo.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.Rename(name, "original"); err != nil {
				t.Fatal(err)
			}
			var want model.SkipReason
			switch kind {
			case "link":
				err = repo.Symlink("other", name)
				want = model.Symlink
			case "fifo":
				err = syscall.Mkfifo(filepath.Join(repo.Name(), name), 0o600)
				want = model.NonRegular
			default:
				err = repo.Rename("other", name)
			}
			if err != nil {
				t.Fatal(err)
			}

			w := walker{snap: &Snapshot{root: tempRoot(t)}}
			type result struct {
				child  *os.Root
				reason model.SkipReason
				err    error
			}
			done := make(chan result, 1)
			go func() {
				child, reason, err := w.openOrCopy(dir, name, name, before)
				done <- result{child, reason, err}
			}()
			select {
			case got := <-done:
				if got.child != nil {
					_ = got.child.Close()
				}
				if got.child != nil || got.reason != want || (got.err != nil) != (kind == "different regular file") {
					t.Fatalf("substituted entry: child=%v reason=%q err=%v", got.child, got.reason, got.err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("opening the replacement blocked")
			}
			if _, err := w.snap.Root().Lstat(name); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unexpected destination after substitution: %v", err)
			}
		})
	}
}

func TestCandidateCount(t *testing.T) {
	repo := tempRoot(t)
	// Hardlink 10,001 entries to one empty template file (same pattern as
	// TestSourceByteBudgets) to exercise the exact 10,000-file cap quickly.
	write(t, repo, "template", nil)
	for i := 10_000; i >= 0; i-- {
		if err := repo.Link("template", fmt.Sprintf("%05d.py", i)); err != nil {
			t.Fatal(err)
		}
	}
	s := snapshot(t, repo)
	if len(s.Files) != 10_000 || !slices.Equal(s.FilesSkipped, []model.SkippedFile{{Path: "10000.py", Reason: model.CountCap}}) {
		t.Fatalf("copied %d, skips %v", len(s.Files), s.FilesSkipped)
	}
	if _, err := s.Root().Stat("10000.py"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("over-budget file: %v", err)
	}
}

func TestCreateSnapshotRootValidation(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	regularFile := filepath.Join(base, "file.py")
	if err := os.WriteFile(regularFile, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(base, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"symlink directory", linkDir},
		{"symlink directory with trailing slash", linkDir + "/"},
		{"regular file", regularFile},
		{"fifo", fifoPath},
		{"nonexistent", filepath.Join(base, "missing")},
		{"empty path", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			done := make(chan error, 1)
			go func() {
				snap, err := CreateSnapshot(t.Context(), tc.path, t.TempDir())
				if snap != nil {
					_ = snap.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("CreateSnapshot(%q) succeeded, want fail-closed error", tc.path)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("CreateSnapshot(%q) blocked", tc.path)
			}
		})
	}
}

func TestSourceByteBudgets(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "oversize.py", make([]byte, (1<<20)+1))
	write(t, repo, "source", make([]byte, 1<<20))
	for i := range 65 {
		if err := repo.Link("source", fmt.Sprintf("%02d.py", i)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, repo, "zero.py", nil)
	s := snapshot(t, repo)
	want := []model.SkippedFile{{Path: "64.py", Reason: model.TotalCap}, {Path: "oversize.py", Reason: model.SizeCap}}
	if len(s.Files) != 65 || !slices.Contains(s.Files, "zero.py") || !slices.Equal(s.FilesSkipped, want) {
		t.Fatalf("copied %d, skips %v", len(s.Files), s.FilesSkipped)
	}
	for _, entry := range want {
		if _, err := s.Root().Stat(entry.Path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("over-budget destination %q: %v", entry.Path, err)
		}
	}
}

func TestCopyBoundsActualReads(t *testing.T) {
	for _, tc := range []struct {
		total, limit int64
		reason       model.SkipReason
	}{{0, 1 << 20, model.SizeCap}, {(64 << 20) - 8, 8, model.TotalCap}} {
		w := walker{snap: &Snapshot{root: tempRoot(t)}, total: tc.total}
		source := bytes.NewReader(make([]byte, (1<<20)+100))
		reason, err := w.copyFile(source, "growing.py")
		if err != nil || reason != tc.reason || w.total != tc.total+tc.limit || source.Size()-int64(source.Len()) != tc.limit+1 {
			t.Fatalf("growth check: reason %q, remaining %d, err %v", reason, source.Len(), err)
		}
		if _, err := w.snap.Root().Stat("growing.py"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("growth left partial copy: %v", err)
		}
	}
}

func TestTraversalGuards(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "plain.txt", nil)
	w := walker{entries: maxEntries - 1}
	if err := w.walk(t.Context(), repo, "", 0, false); err != nil {
		t.Fatalf("exact entry cap: %v", err)
	}
	if err := w.walk(t.Context(), repo, "", 0, false); err == nil || !strings.Contains(err.Error(), "entry limit") {
		t.Fatalf("missing entry limit: %v", err)
	}

	parent := t.TempDir()
	parts := strings.Repeat("d/", maxDepth)
	write(t, repo, parts+"source.py", nil)
	s := snapshot(t, repo)
	if !slices.Equal(s.Files, []string{parts + "source.py"}) {
		t.Fatalf("exact depth cap: %v", s.Files)
	}
	write(t, repo, parts+"d/ignored.txt", nil)
	if _, err := CreateSnapshot(t.Context(), repo.Name(), parent); err == nil || !strings.Contains(err.Error(), "depth limit") {
		t.Fatalf("missing depth limit: %v", err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := CreateSnapshot(ctx, repo.Name(), parent); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing deadline: %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed ingest left temp files: %v, %v", entries, err)
	}
}

func TestRenamedParentUsesPinnedDirectory(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "pkg/source.py", []byte("original"))
	write(t, repo, "other/source.py", []byte("replacement"))
	dir, err := repo.Open("pkg")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	before, err := repo.Lstat("pkg/source.py")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Rename("pkg", "moved"); err != nil {
		t.Fatal(err)
	}
	if err := repo.Symlink("other", "pkg"); err != nil {
		t.Fatal(err)
	}
	w := walker{snap: &Snapshot{root: tempRoot(t)}}
	child, reason, err := w.openOrCopy(dir, "source.py", "pkg/source.py", before)
	if child != nil {
		_ = child.Close()
	}
	if child != nil || reason != "" || err != nil {
		t.Fatalf("pinned directory read: child=%v %q, %v", child, reason, err)
	}
	got, err := w.snap.Root().ReadFile("pkg/source.py")
	if err != nil || string(got) != "original" {
		t.Fatalf("snapshot read %q, %v", got, err)
	}
}

func TestSymlinkedTempParentAndRepoRelPath(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "pkg/source.py", []byte("print(1)\n"))

	base := t.TempDir()
	realParent := filepath.Join(base, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(base, "link")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}

	s, err := CreateSnapshot(t.Context(), repo.Name(), linkParent)
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if s.Dir() != s.Root().Name() {
		t.Fatalf("Dir() = %q, Root().Name() = %q", s.Dir(), s.Root().Name())
	}
	if !strings.HasPrefix(s.Dir(), realParent+"/") {
		t.Fatalf("Dir() %q did not resolve symlinked tempParent %q", s.Dir(), realParent)
	}

	for _, valid := range []string{
		"pkg/source.py",
		"./pkg/source.py",
		s.Dir() + "/pkg/source.py",
		s.Dir() + "//pkg/source.py",
	} {
		if rel, ok := s.RepoRelPath(valid); !ok || rel != "pkg/source.py" {
			t.Fatalf("RepoRelPath(%q) = (%q, %v), want (%q, true)", valid, rel, ok, "pkg/source.py")
		}
	}
	for _, invalid := range []string{"", ".", s.Dir(), "/other/pkg/source.py", "../pkg/source.py"} {
		if rel, ok := s.RepoRelPath(invalid); ok {
			t.Fatalf("RepoRelPath(%q) = (%q, true), want false", invalid, rel)
		}
	}

	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	var nilSnap *Snapshot
	if err := nilSnap.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestDepth256BoundedFDs(t *testing.T) {
	repo := tempRoot(t)
	parts := strings.Repeat("d/", maxDepth)
	write(t, repo, parts+"leaf.py", []byte("x = 1\n"))

	beforeFDs, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	// Restrict open FDs below 3*maxDepth so any regression holding 3 FDs/level fails with EMFILE.
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	capLimit := uint64(len(beforeFDs) + maxDepth + 64)
	if orig.Cur > capLimit {
		limited := orig
		limited.Cur = capLimit
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limited); err != nil {
			t.Fatalf("setrlimit(%d): %v", capLimit, err)
		}
		t.Cleanup(func() {
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig)
		})
	}

	s, err := CreateSnapshot(t.Context(), repo.Name(), t.TempDir())
	if err != nil {
		t.Fatalf("CreateSnapshot at depth %d under FD cap %d failed: %v", maxDepth, capLimit, err)
	}
	defer func() { _ = s.Close() }()
	if !slices.Equal(s.Files, []string{parts + "leaf.py"}) {
		t.Fatalf("unexpected files: %v", s.Files)
	}
}

func TestSnapshotTSConfigs(t *testing.T) {
	repo := tempRoot(t)
	valid := []byte(`{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}`)
	for _, dir := range []string{".", "packages/a", "node_modules/dep", "dist"} {
		write(t, repo, filepath.Join(dir, "tsconfig.json"), valid)
	}
	write(t, repo, "packages/a/src/index.ts", nil)
	write(t, repo, "bad/tsconfig.json", []byte("/*"))
	write(t, repo, "large/tsconfig.json", bytes.Repeat([]byte(" "), maxTSConfigBytes+1))
	outside := tempRoot(t)
	write(t, outside, "external.json", valid)
	for _, sub := range []string{"link", "pipe"} {
		if err := repo.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.Symlink(filepath.Join(outside.Name(), "external.json"), "link/tsconfig.json"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(repo.Name(), "pipe/tsconfig.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		langs, dirs, files []string
	}{
		{"all", nil, []string{".", "packages/a"}, []string{"packages/a/src/index.ts"}},
		{"ts", []string{model.LangTypeScript}, []string{".", "packages/a"}, []string{"packages/a/src/index.ts"}},
		{"js", []string{model.LangJavaScript}, []string{".", "dist", "packages/a"}, nil},
		{"python", []string{model.LangPython}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := snapshotWithOptions(t, repo, Options{Languages: tc.langs})
			var dirs []string
			for _, c := range s.TSConfigs {
				dirs = append(dirs, c.Dir)
				if !slices.Equal(c.Targets("@/*"), []string{filepath.Join(c.Dir, "src/*")}) {
					t.Errorf("unexpected aliases: %+v", c)
				}
			}
			wantSkips := []model.SkippedFile{{Path: "link/tsconfig.json", Reason: model.Symlink}, {Path: "pipe/tsconfig.json", Reason: model.NonRegular}}
			if !slices.Equal(dirs, tc.dirs) || !slices.Equal(s.Files, tc.files) || !slices.Equal(s.FilesSkipped, wantSkips) {
				t.Fatalf("dirs %v, files %v, skips %v", dirs, s.Files, s.FilesSkipped)
			}
			if err := fs.WalkDir(s.Root().FS(), ".", func(name string, entry fs.DirEntry, err error) error {
				if err == nil && entry.Name() == "tsconfig.json" {
					t.Errorf("config copied into snapshot at %q", name)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSnapshotTSConfigCount(t *testing.T) {
	repo := tempRoot(t)
	for i := 64; i >= 0; i-- {
		write(t, repo, fmt.Sprintf("%02d/tsconfig.json", i), []byte("{}"))
	}
	s := snapshot(t, repo)
	if len(s.TSConfigs) != 64 || s.TSConfigs[63].Dir != "63" || len(s.Files) != 0 {
		t.Fatalf("config count %d, source files %v", len(s.TSConfigs), s.Files)
	}
	write(t, repo, "00/tsconfig.json", []byte("{"))
	s = snapshot(t, repo)
	if len(s.TSConfigs) != 63 || s.TSConfigs[0].Dir != "01" || s.TSConfigs[62].Dir != "63" {
		t.Fatalf("malformed config did not consume a slot: %+v", s.TSConfigs)
	}
	// Root tsconfig.json must not be starved by nested subdirectories that sort before 't'.
	write(t, repo, "00/tsconfig.json", []byte("{}"))
	write(t, repo, "tsconfig.json", []byte(`{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}`))
	s = snapshot(t, repo)
	if len(s.TSConfigs) != 64 || s.TSConfigs[0].Dir != "." || s.TSConfigs[63].Dir != "62" {
		t.Fatalf("root tsconfig not prioritized: count=%d first=%+v last=%+v", len(s.TSConfigs), s.TSConfigs[0], s.TSConfigs[len(s.TSConfigs)-1])
	}
}
