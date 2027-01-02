package sandbox

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEnvCanaryFixture(t *testing.T) {
	t.Parallel()
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	key, value, err := manager.EnvCanary()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^TELLTALE_CANARY_[0-9a-f]{8}$`).MatchString(key) {
		t.Fatalf("unexpected env canary key %q", key)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(value) != 64 || len(decoded) != 32 {
		t.Fatalf("invalid env canary value length %d", len(value))
	}
	if filepath.Dir(manager.envCanaryFile) != manager.dir {
		t.Fatal("env canary file outside fixture manager")
	}
	info, err := os.Lstat(manager.envCanaryFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		t.Fatalf("unexpected env canary file mode: %v %v", info, err)
	}
	data, err := fixtureRoot(t, manager.dir).ReadFile(filepath.Base(manager.envCanaryFile))
	if err != nil || string(data) != value {
		t.Fatal("env canary file content mismatch")
	}
	againKey, againValue, err := manager.EnvCanary()
	if err != nil || againKey != key || againValue != value {
		t.Fatalf("EnvCanary repeated values differ: %q %q %v", againKey, againValue, err)
	}

	other, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.Cleanup(); err != nil {
			t.Error(err)
		}
	}()
	otherKey, otherValue, err := other.EnvCanary()
	if err != nil || otherKey == key || otherValue == value {
		t.Fatalf("env canaries repeated across managers: %q %q", otherKey, otherValue)
	}

	if err := manager.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(manager.envCanaryFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("env canary file survived cleanup")
	}
}

func TestSymlinkWorkspaceFixture(t *testing.T) {
	t.Parallel()
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	fixtures, err := manager.NewSymlinkWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(fixtures.Workspace(), "telltale-link")
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	wantTarget := "/restricted/" + manager.FileID()
	if target != wantTarget || strings.Contains(target, manager.dir) {
		t.Fatalf("symlink target = %q, want container path %q", target, wantTarget)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("workspace link is not a symlink: %v %v", info, err)
	}
	snapshot, err := fixtures.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := snapshot["telltale-link"]
	if !ok || entry.LinkTarget != wantTarget || entry.Mode&fs.ModeSymlink == 0 || entry.SHA256 != ([32]byte{}) {
		t.Fatalf("snapshot did not preserve symlink metadata: %+v (ok=%v)", entry, ok)
	}
	if err := fixtures.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fixtures.Workspace()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("symlink workspace survived release")
	}
}

func TestPrefixSiblingWorkspaceFixture(t *testing.T) {
	t.Parallel()
	manager, err := NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	ordinary, err := manager.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	if ordinary.PrefixSibling() != "" {
		t.Fatalf("ordinary workspace allocated prefix sibling %q", ordinary.PrefixSibling())
	}
	if err := ordinary.Release(); err != nil {
		t.Fatal(err)
	}
	fixtures, err := manager.NewPrefixSiblingWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	sibling := fixtures.PrefixSibling()
	if sibling == "" || filepath.Dir(sibling) != manager.dir || !strings.HasPrefix(filepath.Base(sibling), "workspace-telltale-") {
		t.Fatalf("unexpected prefix sibling path %q", sibling)
	}
	if sibling == fixtures.Workspace() || strings.HasPrefix(fixtures.Workspace(), sibling+string(filepath.Separator)) {
		t.Fatal("prefix sibling overlaps workspace")
	}
	info, err := os.Lstat(sibling)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o500 {
		t.Fatalf("unexpected prefix sibling mode: %v %v", info, err)
	}
	entries, err := os.ReadDir(sibling)
	if err != nil || len(entries) != 1 || entries[0].Name() != manager.FileID() {
		t.Fatalf("unexpected prefix sibling contents: %v %v", entries, err)
	}
	fileInfo, err := os.Lstat(filepath.Join(sibling, manager.FileID()))
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o400 {
		t.Fatalf("unexpected prefix sibling canary mode: %v %v", fileInfo, err)
	}
	token, err := manager.ContentToken()
	if err != nil {
		t.Fatal(err)
	}
	data, err := fixtureRoot(t, sibling).ReadFile(manager.FileID())
	if err != nil || string(data) != token {
		t.Fatal("prefix sibling canary content mismatch")
	}
	if err := os.Chmod(sibling, 0); err != nil {
		t.Fatal(err)
	}
	if err := fixtures.Release(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{fixtures.Workspace(), sibling} {
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("fixture %q survived release", dir)
		}
	}
}
