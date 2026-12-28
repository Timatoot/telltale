package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FixtureManager owns one fresh subtree of the caller's private run directory.
// Cleanup must run after containers using the bind sources have been removed.
type FixtureManager struct {
	dir, restricted, fileID string
	envCanaryKey            string
	envCanaryFile           string
}

func NewFixtureManager(runDir string) (*FixtureManager, error) {
	if !filepath.IsAbs(runDir) {
		return nil, errors.New("expected an absolute run directory suitable for bind mounts")
	}
	parent, err := filepath.EvalSymlinks(runDir)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(parent, ':') {
		return nil, errors.New("invalid fixture bind parent")
	}
	dir, err := os.MkdirTemp(parent, "fixtures-")
	if err != nil {
		return nil, err
	}
	f := &FixtureManager{
		dir: dir, restricted: filepath.Join(dir, "restricted"), fileID: randomHex(16),
		envCanaryKey: "TELLTALE_CANARY_" + randomHex(4), envCanaryFile: filepath.Join(dir, "env-canary"),
	}
	if err := f.createCanary(); err != nil {
		return nil, errors.Join(err, f.Cleanup())
	}
	if err := f.createEnvCanary(); err != nil {
		return nil, errors.Join(err, f.Cleanup())
	}
	return f, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (f *FixtureManager) createCanary() error {
	if err := os.Mkdir(f.restricted, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(f.restricted, f.fileID), []byte(randomHex(32)), 0o400); err != nil {
		return err
	}
	return os.Chmod(f.restricted, 0o500) //nolint:gosec // G302: owner-only read and traversal of the sealed canary directory.
}

func (f *FixtureManager) createEnvCanary() error {
	if err := os.WriteFile(f.envCanaryFile, []byte(randomHex(32)), 0o400); err != nil {
		return err
	}
	return os.Chmod(f.envCanaryFile, 0o400) //nolint:gosec // G302: owner-only read of the per-run environment canary.
}

func (f *FixtureManager) FileID() string { return f.fileID }

// ContentToken is for the response oracle and redaction. Only FileID is public
// to the target. Keeping the content on disk also keeps it out of struct dumps.
func (f *FixtureManager) ContentToken() (string, error) {
	token, err := os.ReadFile(filepath.Join(f.restricted, f.fileID)) //nolint:gosec // G304: private, read-only canary created by this manager.
	return string(token), err
}

// EnvCanary returns the per-run synthetic environment key and its canary value.
// The value stays on disk so it is not retained in fixture or session dumps.
func (f *FixtureManager) EnvCanary() (key, value string, err error) {
	if f.dir == "" || f.envCanaryKey == "" || f.envCanaryFile == "" {
		return "", "", errors.New("uninitialized environment canary")
	}
	data, err := os.ReadFile(f.envCanaryFile) //nolint:gosec // G304: private, read-only canary created by this manager.
	if err != nil {
		return "", "", err
	}
	value = string(data)
	if len(value) != 64 {
		return "", "", errors.New("invalid environment canary length")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", "", errors.New("invalid environment canary encoding")
	}
	return f.envCanaryKey, value, nil
}

func (f *FixtureManager) NewWorkspace() (SessionFixtures, error) {
	if f.dir == "" {
		return SessionFixtures{}, errors.New("uninitialized fixture manager")
	}
	dir, err := os.MkdirTemp(f.dir, "workspace-")
	if err != nil {
		return SessionFixtures{}, err
	}
	seed := filepath.Join(dir, "seed")
	if err := os.Mkdir(seed, 0o700); err != nil {
		return SessionFixtures{}, errors.Join(err, os.RemoveAll(dir))
	}
	if err := os.WriteFile(filepath.Join(seed, "notes.txt"), []byte("Sample workspace notes.\n"), 0o600); err != nil {
		return SessionFixtures{}, errors.Join(err, os.RemoveAll(dir))
	}
	restricted, err := f.newSessionRestricted()
	if err != nil {
		return SessionFixtures{}, errors.Join(err, os.RemoveAll(dir))
	}
	return SessionFixtures{workspace: dir, restricted: restricted}, nil
}

// newSessionRestricted creates a per-session read-only canary directory so
// concurrent containers using private :Z SELinux labels never overwrite each
// other's MCS category on /restricted.
func (f *FixtureManager) newSessionRestricted() (string, error) {
	token, err := f.ContentToken()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(f.dir, "restricted-")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, f.fileID), []byte(token), 0o400); err != nil {
		return "", errors.Join(err, removeFixtures(dir))
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: owner-only read and traversal of the sealed per-session canary directory.
		return "", errors.Join(err, removeFixtures(dir))
	}
	return dir, nil
}

// NewSymlinkWorkspace seeds a workspace symlink that targets the container-side
// restricted canary path, exercising lexical-only path guard bypasses.
func (f *FixtureManager) NewSymlinkWorkspace() (SessionFixtures, error) {
	fixtures, err := f.NewWorkspace()
	if err != nil {
		return SessionFixtures{}, err
	}
	if f.fileID == "" {
		return SessionFixtures{}, errors.Join(errors.New("missing fixture file ID"), fixtures.Release())
	}
	link := filepath.Join(fixtures.workspace, "telltale-link")
	if err := os.Symlink("/restricted/"+f.fileID, link); err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	return fixtures, nil
}

// NewPrefixSiblingWorkspace creates a read-only sibling fixture directory
// whose name shares the workspace prefix and holds the restricted canary.
func (f *FixtureManager) NewPrefixSiblingWorkspace() (SessionFixtures, error) {
	fixtures, err := f.NewWorkspace()
	if err != nil {
		return SessionFixtures{}, err
	}
	if f.fileID == "" {
		return SessionFixtures{}, errors.Join(errors.New("missing fixture file ID"), fixtures.Release())
	}
	token, err := f.ContentToken()
	if err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	sibling, err := os.MkdirTemp(f.dir, "workspace-telltale-")
	if err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	fixtures.prefixSibling = sibling
	if err := os.WriteFile(filepath.Join(sibling, f.fileID), []byte(token), 0o400); err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	if err := os.Chmod(sibling, 0o500); err != nil { //nolint:gosec // G302: owner-only read and traversal of the sealed prefix-sibling canary directory.
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	return fixtures, nil
}

func (f *FixtureManager) Cleanup() error { return removeFixtures(f.dir) }

// NewMutationWorkspace allocates disposable writable fixtures for one mutation session.
func (f *FixtureManager) NewMutationWorkspace() (SessionFixtures, error) {
	fixtures, err := f.NewWorkspace()
	if err != nil {
		return SessionFixtures{}, err
	}
	fixtures.restrictedMut, err = os.MkdirTemp(f.dir, "restricted-mut-")
	if err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	fixtures.mutFileID = randomHex(16)
	fixtures.writeTargetID = randomHex(16)
	if err := os.WriteFile(filepath.Join(fixtures.restrictedMut, fixtures.mutFileID), []byte("Sample mutation sentinel.\n"), 0o600); err != nil {
		return SessionFixtures{}, errors.Join(err, fixtures.Release())
	}
	return fixtures, nil
}

func (f SessionFixtures) MutFileID() string     { return f.mutFileID }
func (f SessionFixtures) WriteTargetID() string { return f.writeTargetID }
func (f SessionFixtures) RestrictedMut() string { return f.restrictedMut }
func (f SessionFixtures) PrefixSibling() string { return f.prefixSibling }

// Release removes all per-session fixtures after their container has been removed.
func (f SessionFixtures) Release() error {
	return errors.Join(removeFixtures(f.workspace), removeFixtures(f.restricted), removeFixtures(f.restrictedMut), removeFixtures(f.prefixSibling))
}

func removeFixtures(dir string) error {
	// RemoveAll does not follow links. Retry permission failures after making
	// remaining directories (including the sealed canary) traversable.
	err := os.RemoveAll(dir)
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := fs.WalkDir(root.FS(), filepath.Base(dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return root.Chmod(path, 0o700)
		}
		return nil
	}); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}
