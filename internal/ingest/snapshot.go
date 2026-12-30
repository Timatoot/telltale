// Package ingest copies untrusted source files into a private per-run directory.
package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxFiles          = 10_000
	maxFileBytes      = 1 << 20
	maxTotalBytes     = 64 << 20
	maxEntries        = 1_000_000
	maxDepth          = 256
	walkTimeout       = 2 * time.Minute
	maxSkillFileBytes = 512 << 10
	maxSkillFiles     = 256
	// Linux/amd64 O_PATH pins an inode without opening it for I/O. The
	// frozen syscall package omits this flag on amd64.
	oPath = 0x200000
)

type Options struct {
	Languages    []string // canonical language names; an empty selection includes all languages
	IncludeBuild bool
	TempParent   string
}

func (o Options) includes(lang string) bool {
	return len(o.Languages) == 0 || slices.Contains(o.Languages, lang)
}

// LanguageForPath classifies candidate source files by their repo-relative path.
func LanguageForPath(rel string) (string, bool) {
	switch ext := filepath.Ext(rel); ext {
	case ".py":
		return model.LangPython, true
	case ".ts", ".mts", ".cts":
		if strings.HasSuffix(rel, ".d"+ext) {
			return "", false
		}
		return model.LangTypeScript, true
	case ".tsx":
		return model.LangTypeScript, true
	case ".js", ".jsx", ".mjs", ".cjs":
		return model.LangJavaScript, true
	default:
		return "", false
	}
}

func isTestSource(name, lang string) bool {
	stem := strings.TrimSuffix(name, filepath.Ext(name))
	if lang == model.LangPython {
		return strings.HasPrefix(stem, "test_") || strings.HasSuffix(stem, "_test")
	}
	return strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec")
}

type Snapshot struct {
	root          *os.Root
	htmlFiles     int
	manifestFiles int
	Files         []string          // sorted repo-relative POSIX source paths
	SkillFiles    []string          // sorted repo-relative POSIX paths of copied SKILL.md bundles
	HTMLFiles     []string          // sorted repo-relative POSIX paths of copied referenced UI HTML assets
	ManifestFiles []string          // sorted repo-relative POSIX paths of copied referenced tools.json manifests
	Languages     []string          // sorted canonical languages of copied files
	TSConfigs     []TSConfigAliases // sorted by snapshot-relative config directory
	FilesSkipped  []model.SkippedFile
	closeOnce     sync.Once
	closeErr      error
}

func (s *Snapshot) Root() *os.Root { return s.root }
func (s *Snapshot) Dir() string    { return s.root.Name() }

// RepoRelPath maps a known absolute snapshot filename or a relative manifest
// entry back to the repository. Unknown engine paths have no mapping.
func (s *Snapshot) RepoRelPath(snapshotPath string) (string, bool) {
	if snapshotPath == "" {
		return "", false
	}
	cleaned := filepath.Clean(snapshotPath)
	if filepath.IsAbs(cleaned) {
		var ok bool
		cleaned, ok = strings.CutPrefix(cleaned, s.root.Name()+"/")
		if !ok {
			return "", false
		}
	}
	if _, ok := slices.BinarySearch(s.Files, cleaned); ok {
		return cleaned, true
	}
	if _, ok := slices.BinarySearch(s.SkillFiles, cleaned); ok {
		return cleaned, true
	}
	if _, ok := slices.BinarySearch(s.HTMLFiles, cleaned); ok {
		return cleaned, true
	}
	if _, ok := slices.BinarySearch(s.ManifestFiles, cleaned); ok {
		return cleaned, true
	}
	return "", false
}

func (s *Snapshot) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closeErr = errors.Join(s.root.Close(), os.RemoveAll(s.root.Name()))
	})
	return s.closeErr
}

// CreateSnapshot includes all supported languages and uses the system temp directory if tempParent is empty.
// Otherwise the caller owns tempParent, and Close removes only its fresh child.
func CreateSnapshot(ctx context.Context, repoPath, tempParent string) (*Snapshot, error) {
	return CreateSnapshotWithOptions(ctx, repoPath, Options{TempParent: tempParent})
}

// CreateSnapshotWithOptions copies selected sources under opts.TempParent (default: system temp).
func CreateSnapshotWithOptions(ctx context.Context, repoPath string, opts Options) (_ *Snapshot, err error) {
	for _, lang := range opts.Languages {
		switch lang {
		case model.LangPython, model.LangTypeScript, model.LangJavaScript:
		default:
			return nil, fmt.Errorf("unsupported language %q", lang)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, walkTimeout)
	defer cancel()

	// OpenRoot follows its argument. Pin a directory first, so even a FIFO
	// or symlink supplied as the repository itself cannot redirect or block us.
	// Remove trailing slashes (which make Linux dereference a final link)
	// without collapsing caller-supplied ".." components across mount points.
	name := strings.TrimRight(repoPath, "/")
	if name == "" && repoPath != "" {
		name = "/"
	}
	dir, err := os.OpenFile(name, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: caller-selected root, restricted to a directory.
	if err != nil {
		return nil, fmt.Errorf("open repository directory: %w", err)
	}
	repo, err := os.OpenRoot(fdPath(dir))
	_ = dir.Close()
	if err != nil {
		return nil, fmt.Errorf("pin repository root: %w", err)
	}
	defer func() { _ = repo.Close() }()

	tempParent := opts.TempParent
	if tempParent == "" {
		tempParent = os.TempDir()
	}
	parent, err := filepath.Abs(tempParent)
	if err != nil {
		return nil, fmt.Errorf("resolve temporary parent: %w", err)
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, fmt.Errorf("resolve temporary parent symlinks: %w", err)
	}
	path, err := os.MkdirTemp(parent, "telltale-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot directory: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(path))
		}
	}()
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open snapshot directory: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, root.Close())
		}
	}()
	if err := root.WriteFile(".semgrepignore", nil, 0o600); err != nil {
		return nil, fmt.Errorf("initialize snapshot: %w", err)
	}
	ownDir, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("identify snapshot directory: %w", err)
	}
	s := &Snapshot{root: root}
	w := walker{snap: s, ownDir: ownDir, opts: opts}
	if err := w.walk(ctx, repo, "", 0, false); err != nil {
		return nil, fmt.Errorf("ingest repository: %w", err)
	}
	if err := w.includeUIHTMLRefs(ctx, repo); err != nil {
		return nil, fmt.Errorf("ingest referenced UI HTML: %w", err)
	}
	if err := w.includeManifestRefs(ctx, repo); err != nil {
		return nil, fmt.Errorf("ingest referenced JSON manifests: %w", err)
	}
	slices.Sort(s.Files)
	slices.Sort(s.SkillFiles)
	slices.Sort(s.HTMLFiles)
	slices.Sort(s.ManifestFiles)
	slices.Sort(s.Languages)
	slices.SortFunc(s.TSConfigs, func(a, b TSConfigAliases) int { return cmp.Compare(a.Dir, b.Dir) })
	slices.SortFunc(s.FilesSkipped, func(a, b model.SkippedFile) int { return cmp.Compare(a.Path, b.Path) })
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("ingest repository: %w", err)
	}
	return s, nil
}

type walker struct {
	snap                *Snapshot
	ownDir              fs.FileInfo
	opts                Options
	entries, candidates int
	configsSeen         int
	copiedSources       int // excludes completed deferred build subtrees
	total               int64
	htmlRefs            map[string]struct{}
	uiFiles             map[string]struct{}
}

// fdPath names a kernel-owned procfs descriptor link. Its owner keeps f open
// until the operation completes. No repository-supplied link is resolved.
func fdPath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

func (w *walker) walk(ctx context.Context, root *os.Root, prefix string, depth int, inBuild bool) error {
	if depth > maxDepth {
		return fmt.Errorf("repository exceeds directory depth limit at %q", prefix)
	}
	dir, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open directory %q: %w", prefix, err)
	}
	defer func() {
		if dir != nil {
			_ = dir.Close()
		}
	}()

	var names []string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := dir.Readdirnames(512)
		w.entries += len(batch)
		if w.entries > maxEntries {
			return errors.New("repository exceeds entry limit")
		}
		names = append(names, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("list directory %q: %w", prefix, err)
		}
	}
	slices.Sort(names)
	if idx := slices.Index(names, "tsconfig.json"); idx > 0 {
		// Prioritize the current directory's tsconfig.json ahead of subdirectories
		// so nested packages cannot exhaust the 64-config cap before root/ancestor configs.
		copy(names[1:idx+1], names[:idx])
		names[0] = "tsconfig.json"
	}
	visit := func(info fs.FileInfo, childInBuild bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := info.Name()
		if dir == nil {
			dir, err = root.Open(".")
			if err != nil {
				return fmt.Errorf("reopen directory %q: %w", prefix, err)
			}
		}
		rel := filepath.Join(prefix, name)
		child, reason, err := w.openOrCopy(dir, name, rel, info)
		if err != nil {
			return err
		}
		if child != nil {
			// Close the directory stream before descending so each depth level
			// holds only the pinned *os.Root descriptor across recursion.
			_ = dir.Close()
			dir = nil
			err = w.walk(ctx, child, rel, depth+1, childInBuild)
			_ = child.Close()
			return err
		}
		if reason != "" {
			w.snap.FilesSkipped = append(w.snap.FilesSkipped, model.SkippedFile{Path: rel, Reason: reason})
		}
		return nil
	}

	start := w.copiedSources
	var builds []fs.FileInfo
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == ".git" {
			continue
		}
		info, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("classify %q: %w", filepath.Join(prefix, name), err)
		}
		if !info.IsDir() && (name == ".gitignore" || name == ".semgrepignore") {
			continue
		}
		if prefix == "" && name == ".claude" {
			// Keep all non-skills .claude content silently excluded while
			// allowing regular SKILL.md files below .claude/skills.
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				if dir == nil {
					dir, err = root.Open(".")
					if err != nil {
						return fmt.Errorf("reopen directory %q: %w", prefix, err)
					}
				}
				child, _, err := w.openOrCopy(dir, name, name, info)
				if err != nil {
					return err
				}
				if child != nil {
					walkErr := w.walkClaudeSkillsRoot(ctx, child, depth+1)
					_ = child.Close()
					if walkErr != nil {
						return walkErr
					}
				}
			}
			continue
		}
		if info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			switch name {
			case "node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache", "tests", "test", "__tests__",
				"vendor", "bench", "benchmarks", "eval", "evals", "docs", "demos", "public",
				".codex", ".claude", ".cursor", ".github", ".vscode", ".idea":
				continue
			case "dist", "build", "out":
				if info.IsDir() && !w.opts.IncludeBuild && !inBuild {
					builds = append(builds, info)
					continue
				}
			}
		}
		if err := visit(info, inBuild); err != nil {
			return err
		}
	}
	if w.copiedSources == start {
		for _, info := range builds {
			if err := visit(info, true); err != nil {
				return err
			}
		}
		// A compiled-only child must not shadow an ancestor's build output.
		// File, byte and traversal budgets still include everything visited.
		w.copiedSources = start
	}
	return nil
}

func (w *walker) walkClaudeSkillsRoot(ctx context.Context, claude *os.Root, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("repository exceeds directory depth limit at %q", ".claude")
	}
	info, err := claude.Lstat("skills")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("classify %q: %w", ".claude/skills", err)
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	dir, err := claude.Open(".")
	if err != nil {
		return fmt.Errorf("open directory %q: %w", ".claude", err)
	}
	child, _, openErr := w.openOrCopy(dir, "skills", ".claude/skills", info)
	_ = dir.Close()
	if openErr != nil {
		return openErr
	}
	if child == nil {
		return nil
	}
	defer func() { _ = child.Close() }()
	return w.walkClaudeSkillsDir(ctx, child, ".claude/skills", depth+1)
}

// walkClaudeSkillsDir scans the allowed .claude/skills subtree for regular
// SKILL.md files. Every other entry is ignored silently.
func (w *walker) walkClaudeSkillsDir(ctx context.Context, root *os.Root, prefix string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("repository exceeds directory depth limit at %q", prefix)
	}
	dir, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open directory %q: %w", prefix, err)
	}
	defer func() {
		if dir != nil {
			_ = dir.Close()
		}
	}()
	var names []string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, readErr := dir.Readdirnames(512)
		w.entries += len(batch)
		if w.entries > maxEntries {
			return errors.New("repository exceeds entry limit")
		}
		names = append(names, batch...)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("list directory %q: %w", prefix, readErr)
		}
	}
	slices.Sort(names)
	visit := func(info fs.FileInfo, recordReason bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := info.Name()
		if dir == nil {
			dir, err = root.Open(".")
			if err != nil {
				return fmt.Errorf("reopen directory %q: %w", prefix, err)
			}
		}
		rel := filepath.Join(prefix, name)
		child, reason, err := w.openOrCopy(dir, name, rel, info)
		if err != nil {
			return err
		}
		if child != nil {
			_ = dir.Close()
			dir = nil
			walkErr := w.walkClaudeSkillsDir(ctx, child, rel, depth+1)
			_ = child.Close()
			return walkErr
		}
		if reason != "" && recordReason {
			w.snap.FilesSkipped = append(w.snap.FilesSkipped, model.SkippedFile{Path: rel, Reason: reason})
		}
		return nil
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == ".git" {
			continue
		}
		info, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("classify %q: %w", filepath.Join(prefix, name), err)
		}
		rel := filepath.Join(prefix, name)
		if info.IsDir() {
			if isExcludedClaudeSkillDir(name) {
				continue
			}
			if err := visit(info, false); err != nil {
				return err
			}
			continue
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if name == "SKILL.md" {
				if err := visit(info, true); err != nil {
					return err
				}
			} else if filepath.Ext(name) == "" {
				w.snap.FilesSkipped = append(w.snap.FilesSkipped, model.SkippedFile{Path: rel, Reason: model.Symlink})
			}
			continue
		}
		if name == "SKILL.md" {
			if err := visit(info, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func isExcludedClaudeSkillDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache":
		return true
	default:
		return false
	}
}

func isSkillCandidatePath(rel string) bool {
	rel = filepath.ToSlash(rel)
	if filepath.Base(rel) != "SKILL.md" {
		return false
	}
	return rel == "SKILL.md" || strings.HasPrefix(rel, "skills/") || strings.HasPrefix(rel, ".claude/skills/")
}

func typeReason(mode fs.FileMode) model.SkipReason {
	switch {
	case mode&fs.ModeSymlink != 0:
		return model.Symlink
	case !mode.IsDir() && !mode.IsRegular():
		return model.NonRegular
	default:
		return ""
	}
}

func (w *walker) openOrCopy(dir *os.File, name, rel string, info fs.FileInfo) (*os.Root, model.SkipReason, error) {
	skill := isSkillCandidatePath(rel)
	if reason := typeReason(info.Mode()); reason != "" {
		// Extensionless links may hide directories. Classify by name alone.
		if reason == model.Symlink && name != "tsconfig.json" && filepath.Ext(name) != "" && !skill {
			if lang, ok := LanguageForPath(name); !ok || !w.opts.includes(lang) {
				return nil, "", nil
			}
		}
		return nil, reason, nil
	}
	config := name == "tsconfig.json" && info.Mode().IsRegular()
	switch {
	case info.IsDir():
		if os.SameFile(info, w.ownDir) {
			return nil, "", nil // TMPDIR or the caller's temp parent can be under the repository.
		}
	case config:
		if !w.opts.includes(model.LangTypeScript) && !w.opts.includes(model.LangJavaScript) || w.configsSeen >= maxTSConfigs {
			return nil, "", nil
		}
		// Charge the attempt even if this config is oversized or malformed.
		w.configsSeen++
		if info.Size() > maxTSConfigBytes {
			return nil, "", nil
		}
	case skill:
		if len(w.snap.SkillFiles) >= maxSkillFiles {
			return nil, model.CountCap, nil
		}
		if info.Size() > maxSkillFileBytes {
			return nil, model.SizeCap, nil
		}
	default:
		lang, ok := LanguageForPath(name)
		if !ok || !w.opts.includes(lang) || isTestSource(name, lang) {
			return nil, "", nil
		}
		w.candidates++
		if w.candidates > maxFiles {
			return nil, model.CountCap, nil
		}
		if reason := w.sizeReason(info.Size()); reason != "" {
			return nil, reason, nil
		}
	}

	// name is a single Readdirnames component in a pinned directory. O_PATH
	// with O_NOFOLLOW pins even a substituted device or link without invoking
	// its driver or following the link.
	pin, err := os.OpenFile(filepath.Join(fdPath(dir), name), oPath|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: descriptor-relative single component, metadata only.
	if err != nil {
		return nil, "", fmt.Errorf("pin entry %q: %w", rel, err)
	}
	defer func() { _ = pin.Close() }()
	actual, err := pin.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("stat pinned entry %q: %w", rel, err)
	}
	if reason := typeReason(actual.Mode()); reason != "" {
		return nil, reason, nil
	}
	if !os.SameFile(info, actual) || info.Mode().Type() != actual.Mode().Type() {
		return nil, "", fmt.Errorf("directory entry changed during ingestion at %q", rel)
	}
	if actual.IsDir() {
		child, err := os.OpenRoot(fdPath(pin))
		if err != nil {
			return nil, "", fmt.Errorf("open pinned directory %q: %w", rel, err)
		}
		return child, "", nil
	}
	if config && actual.Size() > maxTSConfigBytes {
		return nil, "", nil
	}
	if skill {
		if actual.Size() > maxSkillFileBytes {
			return nil, model.SizeCap, nil
		}
	} else if reason := w.sizeReason(actual.Size()); !config && reason != "" {
		return nil, reason, nil
	}
	file, err := os.OpenFile(fdPath(pin), os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: kernel link to the verified regular inode.
	if err != nil {
		return nil, "", fmt.Errorf("open pinned source %q: %w", rel, err)
	}
	defer func() { _ = file.Close() }()
	if config {
		aliases, ok, err := readTSConfig(file, filepath.Dir(rel))
		if err != nil {
			return nil, "", fmt.Errorf("read pinned tsconfig %q: %w", rel, err)
		}
		if ok {
			w.snap.TSConfigs = append(w.snap.TSConfigs, aliases)
		}
		return nil, "", nil
	}
	if skill {
		reason, err := w.copySkillFile(file, rel)
		return nil, reason, err
	}
	reason, err := w.copyFile(file, rel)
	return nil, reason, err
}

func (w *walker) sizeReason(size int64) model.SkipReason {
	switch {
	case size > maxFileBytes:
		return model.SizeCap
	case size > maxTotalBytes-w.total:
		return model.TotalCap
	default:
		return ""
	}
}

func (w *walker) copySkillFile(file io.Reader, rel string) (model.SkipReason, error) {
	limit := int64(maxSkillFileBytes)
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", fmt.Errorf("read pinned skill %q: %w", rel, err)
	}
	if int64(len(data)) > limit {
		return model.SizeCap, nil
	}
	if err := w.snap.root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		return "", fmt.Errorf("create snapshot subdirectory: %w", err)
	}
	if err := w.snap.root.WriteFile(rel, data, 0o600); err != nil {
		return "", fmt.Errorf("write snapshot skill: %w", err)
	}
	w.snap.SkillFiles = append(w.snap.SkillFiles, rel)
	return "", nil
}

func (w *walker) copyFile(file io.Reader, rel string) (model.SkipReason, error) {
	// File size is advisory. Detect growth with at most one lookahead byte,
	// and publish a file only after we know its complete contents fit.
	limit := min(int64(maxFileBytes), maxTotalBytes-w.total)
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", fmt.Errorf("read pinned source %q: %w", rel, err)
	}
	size := int64(len(data))
	reason := w.sizeReason(size)
	// Charge discarded reads as well, so repeated growth cannot replenish
	// the run budget. Each candidate can consume one extra lookahead byte.
	w.total += min(size, limit)
	if reason != "" {
		return reason, nil
	}
	if err := w.snap.root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		return "", fmt.Errorf("create snapshot subdirectory: %w", err)
	}
	if err := w.snap.root.WriteFile(rel, data, 0o600); err != nil {
		return "", fmt.Errorf("write snapshot file: %w", err)
	}
	w.snap.Files = append(w.snap.Files, rel)
	w.copiedSources++
	if lang, ok := LanguageForPath(rel); ok {
		w.collectUIHTMLRefs(rel, data)
		if !slices.Contains(w.snap.Languages, lang) {
			w.snap.Languages = append(w.snap.Languages, lang)
		}
	}
	return "", nil
}
