package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/config"
)

type interfileMode string

const (
	interfileAuto interfileMode = "auto"
	interfileOn   interfileMode = "on"
	interfileOff  interfileMode = "off"
)

func (m *interfileMode) String() string {
	return string(*m)
}

func (m *interfileMode) Set(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		*m = interfileAuto
	case "on", "true":
		*m = interfileOn
	case "off", "false":
		*m = interfileOff
	default:
		return fmt.Errorf("invalid --interfile mode %q: expected auto, on, or off", raw)
	}
	return nil
}

func (m *interfileMode) IsBoolFlag() bool { return true }

type sweepConfig struct {
	audit           config.Config
	HelpText        string
	targets, outDir string
	workers         int
	timeout         time.Duration
	interfile       interfileMode
}

func parse(args []string) (sweepConfig, error) {
	cfg := sweepConfig{interfile: interfileAuto}
	if showVersion, err := config.ParseVersionQuery(args, false); showVersion || err != nil {
		cfg.audit.VersionOnly = showVersion
		return cfg, err
	}
	fs := flag.NewFlagSet("telltale-sweep", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&cfg.workers, "workers", min(runtime.NumCPU(), 4), "Parallel local audits")
	fs.DurationVar(&cfg.timeout, "per-repo-timeout", 2*time.Minute, "Maximum time per audit")
	lang := fs.String("lang", "all", "Source languages to scan")
	fs.BoolVar(&cfg.audit.IncludeBuild, "include-build", false, "Include compiled build directories")
	fs.Var(&cfg.interfile, "interfile", "Opengrep interfile mode (--interfile=auto|on|off; bare --interfile means on)")
	fs.StringVar(&cfg.audit.FailOn, "fail-on", config.DefaultFailOn, "Minimum gating severity")
	fs.BoolVar(&cfg.audit.NoColor, "no-color", false, "Disable color")
	fs.StringVar(&cfg.audit.JSONPath, "json", "", "Aggregate JSON destination")
	fs.StringVar(&cfg.outDir, "out-dir", "", "Directory for per-repository JSON reports")
	flags, paths := config.SplitArgs(fs, args)
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return sweepConfig{HelpText: config.FlagUsage(fs, "telltale-sweep <targets-dir-or-manifest> [flags]")}, nil
		}
		return cfg, err
	}
	cfg.audit.Interfile = cfg.interfile == interfileOn
	if len(paths) != 1 || strings.TrimSpace(paths[0]) == "" {
		return cfg, errors.New("expected one targets directory or manifest")
	}
	cfg.targets = paths[0]
	if cfg.workers < 1 || cfg.workers > 32 {
		return cfg, errors.New("--workers must be between 1 and 32")
	}
	if cfg.timeout <= 0 {
		return cfg, errors.New("--per-repo-timeout must be positive")
	}
	if !config.ValidFailOn(cfg.audit.FailOn) {
		return cfg, errors.New("invalid --fail-on severity")
	}
	var err error
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "json" || f.Name == "out-dir") && strings.TrimSpace(f.Value.String()) == "" {
			err = fmt.Errorf("--%s needs a destination", f.Name)
		}
	})
	if err != nil {
		return cfg, err
	}
	cfg.audit.Languages, err = config.ParseLanguages(*lang)
	return cfg, err
}

const (
	maxManifestBytes    = 1 << 20
	maxTargets          = 4096
	maxDirectoryEntries = 65536
)

type targetSpec struct {
	path     string
	anchor   string
	relParts []string
	absolute bool
}

func splitPathParts(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func checkPathLimits(path string) error {
	if len(path) > 4096 {
		return errors.New("local path exceeds length limit")
	}
	parts := splitPathParts(path)
	if len(parts) > 256 || slices.Contains(parts, ".git") {
		return errors.New("path exceeds depth limit or enters VCS metadata")
	}
	return nil
}

// openPinned opens base as an already-resolved host directory and walks every
// component in relParts with O_NOFOLLOW and O_PATH to reject symlinks and avoid
// blocking on FIFOs or device nodes.
func openPinned(base string, relParts []string, directory bool) (*os.File, error) {
	if err := checkPathLimits(base); err != nil {
		return nil, err
	}
	full := base
	if len(relParts) > 0 {
		full = filepath.Join(append([]string{base}, relParts...)...)
		if err := checkPathLimits(full); err != nil {
			return nil, err
		}
	}
	parent, err := os.OpenFile(base, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0) //nolint:gosec // Resolved local directory anchor.
	if err != nil {
		return nil, err
	}
	if len(relParts) == 0 {
		return parent, nil
	}
	// Linux O_PATH pins the inode without opening devices or FIFOs for I/O.
	const oPath = 0x200000
	for i, part := range relParts {
		flags := oPath | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
		if directory || i < len(relParts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(parent.Fd()), part, flags, 0)
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), full) //nolint:gosec // Openat returned a non-negative descriptor.
	}
	if !directory {
		defer func() { _ = parent.Close() }()
		info, err := parent.Stat()
		if err != nil {
			return nil, err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil, errors.New("expected a local directory or regular file")
		}
		return os.Open(fmt.Sprintf("/proc/self/fd/%d", parent.Fd())) //nolint:gosec // Kernel-owned reference to the pinned local inode.
	}
	return parent, nil
}

func openTargetsInput(path string) (*os.File, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	if err := checkPathLimits(abs); err != nil {
		return nil, "", err
	}
	if abs == "/" {
		f, err := openPinned("/", nil, false)
		return f, "/", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(abs)
	f, err := openPinned(parent, []string{name}, false)
	if err != nil {
		return nil, "", err
	}
	return f, filepath.Join(parent, name), nil
}

func openTarget(t targetSpec) (*os.File, error) {
	if err := checkPathLimits(t.path); err != nil {
		return nil, err
	}
	if !t.absolute {
		return openPinned(t.anchor, t.relParts, true)
	}
	if t.path == "/" {
		return openPinned("/", nil, true)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(t.path))
	if err != nil {
		return nil, err
	}
	return openPinned(parent, []string{filepath.Base(t.path)}, true)
}

func resolveOutDirPath(outDir string) (string, error) {
	if outDir == "" {
		return "", nil
	}
	abs, err := filepath.Abs(outDir)
	if err != nil {
		return "", err
	}
	if abs == "/" {
		return "/", nil
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(parent, filepath.Base(abs)), nil
	}
	return abs, nil
}

func discover(ctx context.Context, cfg sweepConfig) ([]targetSpec, error) {
	input, resolvedBase, err := openTargetsInput(cfg.targets)
	if err != nil {
		return nil, fmt.Errorf("open targets: %w", err)
	}
	defer func() { _ = input.Close() }()
	stat, err := input.Stat()
	if err != nil {
		return nil, err
	}
	var targets []targetSpec
	if stat.IsDir() {
		targets, err = directoryTargets(ctx, input, resolvedBase, cfg.outDir)
	} else {
		targets, err = manifestTargets(input, resolvedBase)
	}
	if err != nil {
		return nil, err
	}
	slices.SortFunc(targets, func(a, b targetSpec) int {
		if n := cmp.Compare(a.path, b.path); n != 0 {
			return n
		}
		// Prefer relative specs (stricter per-component O_NOFOLLOW) if both name the same path.
		if a.absolute != b.absolute {
			if !a.absolute {
				return -1
			}
			return 1
		}
		return 0
	})
	return slices.CompactFunc(targets, func(a, b targetSpec) bool { return a.path == b.path }), nil
}

func directoryTargets(ctx context.Context, input *os.File, base, outDir string) ([]targetSpec, error) {
	var targets []targetSpec
	out, err := resolveOutDirPath(outDir)
	if err != nil {
		return nil, err
	}
	entries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := input.ReadDir(256)
		entries += len(batch)
		if entries > maxDirectoryEntries {
			return nil, errors.New("targets directory exceeds entry limit")
		}
		for _, d := range batch {
			path := filepath.Join(base, d.Name())
			if d.Name() != ".git" && path != out && (d.IsDir() || d.Type()&os.ModeSymlink != 0) {
				targets = append(targets, targetSpec{path: path, anchor: base, relParts: []string{d.Name()}})
			}
		}
		if len(targets) > maxTargets {
			return nil, errors.New("too many repositories")
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return targets, nil
}

func manifestTargets(input *os.File, resolvedBase string) ([]targetSpec, error) {
	var rawPaths []string
	b, err := io.ReadAll(io.LimitReader(input, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxManifestBytes {
		return nil, errors.New("manifest exceeds size limit")
	}
	raw := strings.TrimSpace(string(b))
	if strings.HasPrefix(raw, "[") || strings.EqualFold(filepath.Ext(resolvedBase), ".json") {
		if !strings.HasPrefix(raw, "[") {
			return nil, errors.New("expected a JSON array of paths")
		}
		if err := json.Unmarshal(b, &rawPaths); err != nil {
			return nil, fmt.Errorf("decode manifest: %w", err)
		}
	} else {
		for line := range strings.SplitSeq(raw, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				rawPaths = append(rawPaths, line)
			}
			if len(rawPaths) > maxTargets {
				return nil, errors.New("too many repositories")
			}
		}
	}
	if len(rawPaths) > maxTargets {
		return nil, errors.New("too many repositories")
	}
	manifestDir := filepath.Dir(resolvedBase)
	targets := make([]targetSpec, 0, len(rawPaths))
	for _, entry := range rawPaths {
		if strings.TrimSpace(entry) == "" || strings.ContainsRune(entry, 0) {
			return nil, errors.New("invalid manifest path")
		}
		if filepath.IsAbs(entry) {
			targets = append(targets, targetSpec{path: filepath.Clean(entry), absolute: true})
			continue
		}
		cleanRel := filepath.Clean(entry)
		anchor := manifestDir
		var relParts []string
		if cleanRel != "." {
			parts := strings.Split(cleanRel, "/")
			for len(parts) > 0 && parts[0] == ".." {
				anchor = filepath.Dir(anchor)
				parts = parts[1:]
			}
			relParts = parts
		}
		full := anchor
		if len(relParts) > 0 {
			full = filepath.Join(append([]string{anchor}, relParts...)...)
		}
		targets = append(targets, targetSpec{path: full, anchor: anchor, relParts: relParts})
	}
	return targets, nil
}
