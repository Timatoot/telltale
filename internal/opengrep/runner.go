package opengrep

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/report"
)

// SinkAnalyzer stages its assets under RunDir. Verify callers supply the
// same private run directory used for ingest. An empty RunDir uses TMPDIR.
type SinkAnalyzer struct {
	RunDir    string
	Interfile bool
	Jobs      int // Intrafile worker limit. Zero uses up to four CPUs.
	timeout   time.Duration
}

// FatalError signals an execution failure to the CLI.
type FatalError struct{ cause error }

func (e *FatalError) Error() string { return "opengrep: " + e.cause.Error() }
func (e *FatalError) Unwrap() error { return e.cause }
func (e *FatalError) ExitCode() int { return 2 }

const number = "(0|[1-9][0-9]*)"
const identifier = "(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"

var semver = regexp.MustCompile("^" + number + "\\." + number + "\\." + number + "(?:-(" + identifier + "(?:\\." + identifier + ")*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$")

func supported(version string) bool {
	m := semver.FindStringSubmatch(version)
	return m != nil && m[1] == "2" && (m[2] != "0" || m[3] != "0" || m[4] == "")
}

func (a SinkAnalyzer) Preflight(ctx context.Context) (_ string, err error) {
	stage, err := a.stage()
	if err != nil {
		return "", &FatalError{err}
	}
	defer finishStage(stage, &err)
	data, err := SinkAnalyzer{}.command(ctx, stage, 4096, false, "--version")
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(data))
	if !supported(version) {
		return "", errors.New("expected Opengrep version >= 2.0.0 and < 3.0.0")
	}
	fixtures := []string{"selftest_fixture.py", "selftest_fixture.ts", "selftest_fixture.js"}
	matches, err := SinkAnalyzer{Jobs: a.Jobs}.fixtureScan(ctx, stage, "fixture", fixtures)
	if err != nil {
		return "", err
	}
	for _, name := range fixtures {
		if !slices.ContainsFunc(matches, func(m SinkMatch) bool {
			return m.RuleID == "fs-read" && m.Span.Path == name
		}) {
			return "", fmt.Errorf("preflight missing expected fs-read match in %s", name)
		}
	}
	if a.Interfile {
		if err := preflightInterfile(ctx, stage); err != nil {
			return "", fmt.Errorf("interfile preflight: %w", err)
		}
	}
	return version, nil
}

var interfileFixtures = []string{
	"selftest_interfile_entry.py", "selftest_interfile_helper.py",
	"selftest_interfile_entry.ts", "selftest_interfile_helper.ts",
}

func preflightInterfile(ctx context.Context, stage string) error {
	matches, err := SinkAnalyzer{Interfile: true}.fixtureScan(ctx, stage, "interfile", interfileFixtures)
	if err != nil {
		return err
	}
	for _, ext := range []string{".py", ".ts"} {
		entry, helper := "selftest_interfile_entry"+ext, "selftest_interfile_helper"+ext
		if !slices.ContainsFunc(matches, func(m SinkMatch) bool {
			return m.RuleID == "fs-read" && m.Span.Path == helper && len(m.TaintTrace) > 0 && m.TaintTrace[0].Path == entry
		}) {
			return fmt.Errorf("missing fs-read trace from %s to %s", entry, helper)
		}
	}
	return nil
}

func (a SinkAnalyzer) fixtureScan(ctx context.Context, stage, dir string, fixtures []string) ([]SinkMatch, error) {
	target := filepath.Join(stage, dir)
	if err := os.Mkdir(target, 0o700); err != nil {
		return nil, err
	}
	for _, name := range fixtures {
		contents, err := assets.ReadFile(name)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(target, name), contents, 0o600); err != nil {
			return nil, err
		}
	}
	out, err := a.scan(ctx, stage, target, false)
	if err != nil {
		return nil, err
	}
	if len(out.Paths.Skipped) != 0 || len(out.SkippedRules) != 0 {
		return nil, errors.New("preflight scan reported skipped paths or rules")
	}
	result, err := out.result(fixtures, func(path string) (string, bool) {
		name := strings.TrimPrefix(path, target+string(filepath.Separator))
		return name, slices.Contains(fixtures, name)
	})
	if err != nil {
		return nil, err
	}
	if len(result.FilesSkipped) != 0 {
		return nil, fmt.Errorf("preflight skipped %s", result.FilesSkipped[0].Path)
	}
	if len(result.ParseErrors) != 0 {
		return nil, errors.New("preflight fixture scan reported an engine error")
	}
	return result.Matches, nil
}

// largeFileShardBytes triggers parallel rule-pack sharding during intrafile
// scans when a snapshot contains at least one file of this size or larger.
// Opengrep parallelizes -j across files rather than rules, so large source
// files otherwise serialize all rules onto one CPU core.
const (
	largeFileShardBytes = 64 << 10
	smallFileBatchSize  = 256
)

func (a SinkAnalyzer) effectiveJobs() int {
	jobs := min(4, runtime.NumCPU())
	if a.Jobs > 0 {
		jobs = min(jobs, a.Jobs)
	}
	if a.Interfile {
		return 1
	}
	return jobs
}

func (a SinkAnalyzer) Analyze(ctx context.Context, snapshot *ingest.Snapshot) (_ Result, err error) {
	if jobs := a.effectiveJobs(); !a.Interfile && jobs > 1 {
		largeFiles, smallFiles := partitionSnapshotFiles(snapshot)
		if len(largeFiles) > 0 {
			return a.analyzeSharded(ctx, snapshot, largeFiles, smallFiles, jobs)
		}
	}
	stage, err := a.stage()
	if err != nil {
		return Result{}, &FatalError{err}
	}
	defer finishStage(stage, &err)
	out, err := a.scan(ctx, stage, snapshot.Dir(), true)
	if err != nil {
		return Result{}, err
	}
	return out.result(snapshot.Files, snapshot.RepoRelPath)
}

type sizedFile struct {
	rel  string
	size int64
}

func partitionSnapshotFiles(snapshot *ingest.Snapshot) (large, small []string) {
	if snapshot == nil || snapshot.Root() == nil {
		return nil, nil
	}
	root := snapshot.Root()
	var sizedLarge []sizedFile
	for _, rel := range snapshot.Files {
		info, err := root.Lstat(rel)
		if err != nil {
			small = append(small, rel)
			continue
		}
		if info.Size() >= largeFileShardBytes {
			sizedLarge = append(sizedLarge, sizedFile{rel: rel, size: info.Size()})
		} else {
			small = append(small, rel)
		}
	}
	if len(sizedLarge) == 0 {
		return nil, nil
	}
	// Schedule largest files first (LPT) to minimize tail stragglers across workers.
	slices.SortFunc(sizedLarge, func(a, b sizedFile) int {
		if a.size != b.size {
			if a.size > b.size {
				return -1
			}
			return 1
		}
		return strings.Compare(a.rel, b.rel)
	})
	large = make([]string, len(sizedLarge))
	for i, f := range sizedLarge {
		large[i] = f.rel
	}
	return large, small
}

// ruleShardGroups partitions embedded rule files into shardCount balanced
// groups (2 <= shardCount <= 4) using longest-processing-time greedy
// assignment by YAML byte size so the heaviest rules run on separate cores
// without exceeding the caller's concurrency budget.
func ruleShardGroups(shardCount int) ([][]string, error) {
	if shardCount < 2 || shardCount > 4 {
		return nil, fmt.Errorf("rule shard count %d out of range [2, 4]", shardCount)
	}
	rulesFS, err := fs.Sub(assets, "rules")
	if err != nil {
		return nil, err
	}
	var files []sizedFile
	err = fs.WalkDir(rulesFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(rel, ".yaml") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, sizedFile{rel: rel, size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b sizedFile) int {
		if a.size != b.size {
			if a.size > b.size {
				return -1
			}
			return 1
		}
		return strings.Compare(a.rel, b.rel)
	})
	if shardCount > len(files) {
		shardCount = len(files)
	}
	groups := make([][]string, shardCount)
	loads := make([]int64, shardCount)
	for _, file := range files {
		target := 0
		for i := 1; i < len(loads); i++ {
			if loads[i] < loads[target] {
				target = i
			}
		}
		groups[target] = append(groups[target], file.rel)
		loads[target] += file.size
	}
	for i := range groups {
		slices.Sort(groups[i])
	}
	return groups, nil
}

type scanTask struct {
	stageDir string
	files    []string
}

func (a SinkAnalyzer) analyzeSharded(ctx context.Context, snapshot *ingest.Snapshot, largeFiles, smallFiles []string, jobs int) (_ Result, err error) {
	shardCount := min(jobs, 4)
	groups, err := ruleShardGroups(shardCount)
	if err != nil {
		return Result{}, &FatalError{err}
	}
	parent, err := a.stageParent()
	if err != nil {
		return Result{}, &FatalError{err}
	}
	stage, err := os.MkdirTemp(parent, "telltale-opengrep-*")
	if err != nil {
		return Result{}, &FatalError{err}
	}
	defer finishStage(stage, &err)

	shardDirs := make([]string, len(groups))
	for i, files := range groups {
		dir := filepath.Join(stage, "shard-"+strconv.Itoa(i))
		if err := stageRuleSubset(dir, files); err != nil {
			return Result{}, &FatalError{err}
		}
		shardDirs[i] = dir
	}

	var tasks []scanTask
	for _, rel := range largeFiles {
		for _, dir := range shardDirs {
			tasks = append(tasks, scanTask{stageDir: dir, files: []string{rel}})
		}
	}
	if len(smallFiles) > 0 {
		allDir := filepath.Join(stage, "all")
		rulesFS, err := fs.Sub(assets, "rules")
		if err != nil {
			return Result{}, &FatalError{err}
		}
		if err := os.CopyFS(filepath.Join(allDir, "rules"), rulesFS); err != nil {
			return Result{}, &FatalError{err}
		}
		for start := 0; start < len(smallFiles); start += smallFileBatchSize {
			end := min(start+smallFileBatchSize, len(smallFiles))
			tasks = append(tasks, scanTask{stageDir: allDir, files: smallFiles[start:end]})
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, a.commandTimeout())
	defer cancel()

	results := make([]Result, len(tasks))
	errs := make([]error, len(tasks))
	shardAnalyzer := SinkAnalyzer{RunDir: a.RunDir, Jobs: 1, timeout: a.timeout}
	work := make(chan int, len(tasks))
	for i := range tasks {
		work <- i
	}
	close(work)

	workers := min(jobs, len(tasks))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range work {
				if runCtx.Err() != nil {
					if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
						errs[idx] = fmt.Errorf("scan timeout: %w", runCtx.Err())
					} else {
						errs[idx] = runCtx.Err()
					}
					return
				}
				task := tasks[idx]
				targets := make([]string, len(task.files))
				for i, rel := range task.files {
					targets[i] = filepath.Join(snapshot.Dir(), filepath.FromSlash(rel))
				}
				out, scanErr := shardAnalyzer.scanTargets(runCtx, task.stageDir, snapshot.Dir(), true, targets)
				if scanErr != nil {
					errs[idx] = scanErr
					cancel()
					return
				}
				res, resErr := out.result(task.files, snapshot.RepoRelPath)
				if resErr != nil {
					errs[idx] = resErr
					cancel()
					return
				}
				results[idx] = res
			}
		}()
	}
	wg.Wait()

	for _, shardErr := range errs {
		if shardErr != nil && !errors.Is(shardErr, context.Canceled) {
			return Result{}, shardErr
		}
	}
	for _, shardErr := range errs {
		if shardErr != nil {
			return Result{}, shardErr
		}
	}
	return mergeResults(results), nil
}

func stageRuleSubset(shardDir string, files []string) error {
	rulesRoot := filepath.Join(shardDir, "rules")
	for _, rel := range files {
		data, err := assets.ReadFile("rules/" + rel)
		if err != nil {
			return err
		}
		dest := filepath.Join(rulesRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func finishStage(stage string, err *error) {
	if cause := errors.Join(*err, os.RemoveAll(stage)); cause != nil {
		*err = &FatalError{cause}
	}
}

func (a SinkAnalyzer) stageParent() (string, error) {
	parent := a.RunDir
	if parent == "" {
		parent = os.TempDir()
	}
	parent, err := filepath.Abs(parent)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(parent)
}

func (a SinkAnalyzer) stage() (string, error) {
	parent, err := a.stageParent()
	if err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(parent, "telltale-opengrep-*")
	if err != nil {
		return "", err
	}
	rules, err := fs.Sub(assets, "rules")
	if err == nil {
		err = os.CopyFS(filepath.Join(stage, "rules"), rules)
	}
	if err != nil {
		return "", errors.Join(err, os.RemoveAll(stage))
	}
	return stage, nil
}

func (a SinkAnalyzer) commandTimeout() time.Duration {
	if a.timeout > 0 {
		return a.timeout
	}
	if a.Interfile {
		return 2 * time.Minute
	}
	return 10 * time.Minute
}

func (a SinkAnalyzer) scan(ctx context.Context, stage, target string, partial bool) (scanOutput, error) {
	return a.scanTargets(ctx, stage, target, partial, []string{target})
}

func (a SinkAnalyzer) scanTargets(ctx context.Context, stage, projectRoot string, partial bool, targets []string) (scanOutput, error) {
	jobs := a.effectiveJobs()
	args := []string{"scan", "--config", filepath.Join(stage, "rules"),
		"--json", "--quiet", "--disable-nosem", "--max-target-bytes", "1048576", "--timeout", "15",
		"--taint-intrafile", "-j", strconv.Itoa(jobs), "--project-root", projectRoot}
	if a.Interfile {
		// Keep the entry-point source even if the helper parameter also matches a source.
		args = append(args, "--enable-interfile", "--interfile-dedup-by=source-sink", "--max-memory", "2048", "--interfile-timeout", "30")
	}
	args = append(args, targets...)
	data, err := a.command(ctx, stage, 64<<20, partial, args...)
	if err != nil {
		return scanOutput{}, err
	}
	return decodeScan(data)
}

func (a SinkAnalyzer) command(ctx context.Context, stage string, limit int, partial bool, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.commandTimeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, "opengrep", args...)
	cmd.Dir = stage
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	stdout := limitedOutput{limit: limit, cancel: cancel}
	var stderr diagnosticTail
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if stdout.overflow {
		return nil, fmt.Errorf("stdout exceeds %d bytes", limit)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%s timeout: %w", args[0], ctx.Err())
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Sys() == syscall.WaitStatus(syscall.SIGKILL) {
		return nil, fmt.Errorf("%s killed (possible out of memory): %w", args[0], err)
	}
	if err != nil && (!partial || !errors.As(err, &exit) || exit.ExitCode() != 3) {
		return nil, fmt.Errorf("run %s: %w (%s)", args[0], err, report.Sanitize(stderr.String(), "", 4096))
	}
	return stdout.buf.Bytes(), nil
}

type limitedOutput struct {
	buf      bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > o.limit-o.buf.Len() {
		o.overflow = true
		o.cancel()
		return 0, errors.New("stdout overflow")
	}
	return o.buf.Write(p)
}

// diagnosticTail retains only the last 4 KiB, even for chatty engine failures.
type diagnosticTail struct {
	data       [4096]byte
	next, size int
}

func (t *diagnosticTail) Write(p []byte) (int, error) {
	n := len(p)
	if n >= len(t.data) {
		p = p[n-len(t.data):]
	}
	first := copy(t.data[t.next:], p)
	copy(t.data[:], p[first:])
	t.next = (t.next + len(p)) % len(t.data)
	t.size = min(len(t.data), t.size+len(p))
	return n, nil
}
func (t *diagnosticTail) String() string {
	if t.size < len(t.data) {
		return string(t.data[:t.size])
	}
	return string(t.data[t.next:]) + string(t.data[:t.next])
}
