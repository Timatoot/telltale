package main

import (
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

type sweepConfig struct {
	audit           config.Config
	targets, outDir string
	workers         int
	timeout         time.Duration
}

func parse(args []string) (sweepConfig, error) {
	var cfg sweepConfig
	fs := flag.NewFlagSet("telltale-sweep", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&cfg.workers, "workers", min(runtime.NumCPU(), 4), "Parallel local audits")
	fs.DurationVar(&cfg.timeout, "per-repo-timeout", 2*time.Minute, "Maximum time per audit")
	lang := fs.String("lang", "all", "Source languages to scan")
	fs.BoolVar(&cfg.audit.IncludeBuild, "include-build", false, "Include compiled build directories")
	fs.BoolVar(&cfg.audit.Interfile, "interfile", false, "Enable Opengrep interfile analysis")
	fs.StringVar(&cfg.audit.FailOn, "fail-on", config.DefaultFailOn, "Minimum gating severity")
	fs.BoolVar(&cfg.audit.NoColor, "no-color", false, "Disable color")
	fs.StringVar(&cfg.audit.JSONPath, "json", "", "Aggregate JSON destination")
	fs.StringVar(&cfg.outDir, "out-dir", "", "Directory for per-repository JSON reports")
	flags, paths := config.SplitArgs(fs, args)
	if err := fs.Parse(flags); err != nil {
		return cfg, err
	}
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

// openLocal pins each directory component before opening the next one. This
// also rejects symlinks substituted after discovery and avoids blocking on FIFOs.
func openLocal(path string, directory bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if len(abs) > 4096 {
		return nil, errors.New("local path exceeds length limit")
	}
	parts := strings.Split(strings.Trim(abs, "/"), "/")
	if len(parts) > 256 || slices.Contains(parts, ".git") {
		return nil, errors.New("path exceeds depth limit or enters VCS metadata")
	}
	parent, err := os.Open("/")
	if err != nil || abs == "/" {
		return parent, err
	}
	// Linux O_PATH pins the inode without opening devices or FIFOs for I/O.
	const oPath = 0x200000
	for i, part := range parts {
		flags := oPath | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
		if directory || i < len(parts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(parent.Fd()), part, flags, 0)
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), abs) //nolint:gosec // Openat returned a non-negative descriptor.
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

func discover(ctx context.Context, cfg sweepConfig) ([]string, error) {
	input, err := openLocal(cfg.targets, false)
	if err != nil {
		return nil, fmt.Errorf("open targets: %w", err)
	}
	defer func() { _ = input.Close() }()
	stat, err := input.Stat()
	if err != nil {
		return nil, err
	}
	base, err := filepath.Abs(cfg.targets)
	if err != nil {
		return nil, err
	}
	var paths []string
	if stat.IsDir() {
		paths, err = directoryTargets(ctx, input, base, cfg.outDir)
	} else {
		paths, err = manifestTargets(input, base)
	}
	if err != nil {
		return nil, err
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func directoryTargets(ctx context.Context, input *os.File, base, outDir string) ([]string, error) {
	var paths []string
	out := ""
	if outDir != "" {
		var err error
		out, err = filepath.Abs(outDir)
		if err != nil {
			return nil, err
		}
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
				paths = append(paths, path)
			}
		}
		if len(paths) > maxTargets {
			return nil, errors.New("too many repositories")
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return paths, nil
}

func manifestTargets(input *os.File, base string) ([]string, error) {
	var paths []string
	b, err := io.ReadAll(io.LimitReader(input, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxManifestBytes {
		return nil, errors.New("manifest exceeds size limit")
	}
	raw := strings.TrimSpace(string(b))
	if strings.HasPrefix(raw, "[") || strings.EqualFold(filepath.Ext(base), ".json") {
		if !strings.HasPrefix(raw, "[") {
			return nil, errors.New("expected a JSON array of paths")
		}
		if err := json.Unmarshal(b, &paths); err != nil {
			return nil, fmt.Errorf("decode manifest: %w", err)
		}
	} else {
		for line := range strings.SplitSeq(raw, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				paths = append(paths, line)
			}
			if len(paths) > maxTargets {
				return nil, errors.New("too many repositories")
			}
		}
	}
	if len(paths) > maxTargets {
		return nil, errors.New("too many repositories")
	}
	for i, path := range paths {
		if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
			return nil, errors.New("invalid manifest path")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(base), path)
		}
		paths[i] = filepath.Clean(path)
	}
	return paths, nil
}
