package report

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type shortWriter struct{ n int }

func (w shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return w.n, nil
	}
	return len(p), nil
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteConsole(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := WriteConsole(t.Context(), &buf, []byte("hello")); err != nil || buf.String() != "hello" {
		t.Fatalf("WriteConsole normal: got %q, err %v", buf.String(), err)
	}
	if err := WriteConsole(t.Context(), shortWriter{n: 2}, []byte("hello")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WriteConsole short = %v, want io.ErrShortWrite", err)
	}
	boom := errors.New("broken pipe")
	if err := WriteConsole(t.Context(), failingWriter{err: boom}, []byte("hello")); !errors.Is(err, boom) {
		t.Fatalf("WriteConsole err = %v, want %v", err, boom)
	}
}

func TestPublishSourcePathAndMultiArtifactRollback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	spool := filepath.Join(t.TempDir(), "spool.json")
	if err := os.WriteFile(spool, []byte(`{"spooled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("old-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	created := filepath.Join(dir, "new.html")

	// Failing terminal callback must roll back both overwritten and newly created files.
	termErr := errors.New("terminal failed")
	err := Publish(t.Context(), []Artifact{
		{Name: "JSON", Path: existing, SourcePath: spool},
		{Name: "HTML", Path: created, Data: []byte("<html/>")},
	}, func() error { return termErr })
	if !errors.Is(err, termErr) {
		t.Fatalf("Publish err = %v, want %v", err, termErr)
	}
	readInDir := func(dir, name string) ([]byte, error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = root.Close() }()
		return root.ReadFile(name)
	}
	gotExisting, err := readInDir(dir, "existing.json")
	if err != nil || string(gotExisting) != "old-content" {
		t.Fatalf("existing file after rollback = %q, err %v", gotExisting, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "existing.json" {
		t.Fatalf("leftover entries after rollback: %v, err %v", entries, err)
	}

	// Succeeding publish replaces existing and creates new file with zero temp/bak leftovers.
	if err := Publish(t.Context(), []Artifact{
		{Name: "JSON", Path: existing, SourcePath: spool},
		{Name: "HTML", Path: created, Data: []byte("<html/>")},
	}, func() error { return nil }); err != nil {
		t.Fatalf("Publish success failed: %v", err)
	}
	gotExisting, err = readInDir(dir, "existing.json")
	if err != nil || string(gotExisting) != `{"spooled":true}` {
		t.Fatalf("spooled publish content = %q, err %v", gotExisting, err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries after commit = %v, err %v", entries, err)
	}
}

func TestPublishSymlinkReplaceAndRollbackPreservesTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "target.txt")
	if err := os.WriteFile(outside, []byte("do-not-touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	readOutside := func() ([]byte, error) {
		root, err := os.OpenRoot(outsideDir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = root.Close() }()
		return root.ReadFile("target.txt")
	}
	linkPath := filepath.Join(dir, "report.json")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	// Rollback restores the original symlink and never writes through to outside.
	if err := Publish(t.Context(), []Artifact{
		{Name: "JSON", Path: linkPath, Data: []byte(`{"new":1}`)},
	}, func() error { return errors.New("abort") }); err == nil {
		t.Fatal("expected rollback error")
	}
	info, err := os.Lstat(linkPath)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink not restored after rollback: info=%v err=%v", info, err)
	}
	target, err := os.Readlink(linkPath)
	if err != nil || target != outside {
		t.Fatalf("restored symlink target = %q, want %q (err=%v)", target, outside, err)
	}
	outsideBytes, err := readOutside()
	if err != nil || string(outsideBytes) != "do-not-touch" {
		t.Fatalf("symlink target mutated during rollback: %q (%v)", outsideBytes, err)
	}

	// Successful commit replaces the symlink atomically without modifying outside.
	if err := Publish(t.Context(), []Artifact{
		{Name: "JSON", Path: linkPath, Data: []byte(`{"committed":1}`)},
	}, func() error { return nil }); err != nil {
		t.Fatalf("commit over symlink failed: %v", err)
	}
	info, err = os.Lstat(linkPath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("committed path should be regular file, got %v (%v)", info, err)
	}
	outsideBytes, err = readOutside()
	if err != nil || string(outsideBytes) != "do-not-touch" {
		t.Fatalf("symlink target mutated during commit: %q (%v)", outsideBytes, err)
	}
}

func TestPublishRejectsInvalidSpecialAndAliasedDestinations(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realDir := filepath.Join(base, "out")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(base, "alias")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(realDir, "pipe.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(realDir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		artifacts []Artifact
		wantErr   string
	}{
		{"empty path", []Artifact{{Name: "JSON", Path: ""}}, "expected a file destination"},
		{"dot path", []Artifact{{Name: "JSON", Path: "."}}, "expected a file destination"},
		{"trailing slash", []Artifact{{Name: "JSON", Path: realDir + "/"}}, "expected a file destination"},
		{"missing parent dir", []Artifact{{Name: "JSON", Path: filepath.Join(base, "nope", "a.json")}}, "resolve directory"},
		{"symlink-aliased duplicates", []Artifact{
			{Name: "JSON", Path: filepath.Join(realDir, "same.json"), Data: []byte("{}")},
			{Name: "HTML", Path: filepath.Join(aliasDir, "same.json"), Data: []byte("<html/>")},
		}, "must be distinct"},
		{"fifo special file", []Artifact{{Name: "JSON", Path: fifoPath, Data: []byte("{}")}}, "special file"},
		{"existing directory", []Artifact{{Name: "JSON", Path: subDir, Data: []byte("{}")}}, "publish staged file"},
		{"missing spool source", []Artifact{{Name: "JSON", Path: filepath.Join(realDir, "s.json"), SourcePath: filepath.Join(base, "missing.spool")}}, "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := Publish(t.Context(), tc.artifacts, func() error { return nil })
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Publish(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// Pre-canceled context aborts before committing.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	target := filepath.Join(realDir, "canceled.json")
	if err := Publish(ctx, []Artifact{{Name: "JSON", Path: target, Data: []byte("{}")}}, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Publish err = %v, want context.Canceled", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pre-canceled Publish left file %s (%v)", target, err)
	}
}
