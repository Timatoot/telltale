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
	// Semaphore optionally bounds global Opengrep thread weight across
	// concurrent analyses sharing the same limiter. Nil is unconstrained.
	Semaphore *WeightedSemaphore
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
	stage, err := a.stagePreflight()
	if err != nil {
		return "", &FatalError{err}
	}
	defer finishStage(stage, &err)
	data, err := SinkAnalyzer{Semaphore: a.Semaphore}.command(ctx, 1, stage, 4096, false, "--version")
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(data))
	if !supported(version) {
		return "", errors.New("expected Opengrep version >= 2.0.0 and < 3.0.0")
	}
	fixtures := []string{"selftest_fixture.py", "selftest_fixture.ts", "selftest_fixture.js"}
	matches, err := SinkAnalyzer{Jobs: 1, Semaphore: a.Semaphore}.fixtureScan(ctx, stage, "fixture", fixtures)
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
		if err := preflightInterfile(ctx, stage, a.Semaphore); err != nil {
			return "", fmt.Errorf("interfile preflight: %w", err)
		}
	}
	return version, nil
}

var interfileFixtures = []string{
	"selftest_interfile_entry.py", "selftest_interfile_helper.py",
	"selftest_interfile_entry.ts", "selftest_interfile_helper.ts",
}

func preflightInterfile(ctx context.Context, stage string, semaphore *WeightedSemaphore) error {
	matches, err := SinkAnalyzer{Interfile: true, Semaphore: semaphore}.fixtureScan(ctx, stage, "interfile", interfileFixtures)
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

func (a SinkAnalyzer) effectiveJobsFor(fileCount int) int {
	jobs := a.effectiveJobs()
	if !a.Interfile && fileCount > 0 && fileCount <= 4 {
		return 1
	}
	return jobs
}

func (a SinkAnalyzer) Analyze(ctx context.Context, snapshot *ingest.Snapshot) (_ Result, err error) {
	if len(snapshot.Files) == 0 {
		return Result{}, nil
	}
	plan, err := buildSnapshotPlan(snapshot, a.Interfile)
	if err != nil {
		return Result{}, &FatalError{err}
	}
	if len(plan.stagedRules) == 0 {
		return Result{}, nil
	}
	if a.Interfile && len(snapshot.Files) >= 6 {
		a.refineInterfilePlan(ctx, snapshot, plan)
		if len(plan.stagedRules) == 0 {
			return Result{}, nil
		}
	}
	realRules := 0
	for _, sr := range plan.stagedRules {
		if !sr.isCoverageProbe {
			realRules++
		}
	}
	if jobs := a.effectiveJobs(); !a.Interfile && jobs > 1 && realRules >= 4 && plan.totalYAML >= 128<<10 {
		largeFiles, smallFiles := partitionPlanFiles(snapshot, plan.scanFiles)
		if len(largeFiles) > 0 {
			return a.analyzeShardedPlan(ctx, snapshot, plan, largeFiles, smallFiles, jobs)
		}
	}
	stage, err := a.stagePlan(plan.stagedRules)
	if err != nil {
		return Result{}, &FatalError{err}
	}
	defer finishStage(stage, &err)
	scanAnalyzer := a
	if !a.Interfile {
		if realRules == 0 {
			scanAnalyzer.Jobs = 1
		} else {
			scanAnalyzer.Jobs = a.effectiveJobsFor(len(plan.targetedFiles))
		}
	}
	out, err := scanAnalyzer.scan(ctx, stage, snapshot.Dir(), true)
	if err != nil {
		return Result{}, err
	}
	result, err := out.result(plan.scanFiles, plan.canonicalRepoRel(snapshot.RepoRelPath))
	if err != nil {
		return Result{}, err
	}
	return plan.expandResult(result), nil
}

// refineInterfilePlan runs a fast search-mode sink-existence probe over candidate
// interfile taint rules so rules with zero real AST sinks in the snapshot are skipped
// before Opengrep's expensive per-rule interfile call-graph analysis. Fails open on
// any probe error or partial failure so recall is never reduced.
func (a SinkAnalyzer) refineInterfilePlan(ctx context.Context, snapshot *ingest.Snapshot, plan *snapshotScanPlan) {
	var probeRules []stagedRule
	probedRel := make(map[string]bool)
	idToRel := make(map[string]string)

	for _, sr := range plan.stagedRules {
		if !sr.hasInterfile {
			continue
		}
		probeYAML, ids, ok := buildSinkProbeYAML(sr.rel, sr.unscopedYAML, sr.matchedFiles)
		if !ok {
			continue
		}
		probeRules = append(probeRules, stagedRule{rel: sr.rel, yamlBytes: probeYAML})
		probedRel[sr.rel] = true
		for _, id := range ids {
			idToRel[id] = sr.rel
		}
	}
	if len(probeRules) < 4 {
		return
	}
	stage, err := a.stagePlan(probeRules)
	if err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(stage) }()

	probeAnalyzer := SinkAnalyzer{
		RunDir:    a.RunDir,
		Jobs:      1,
		Semaphore: a.Semaphore,
		timeout:   min(30*time.Second, a.commandTimeout()),
	}
	out, err := probeAnalyzer.scan(ctx, stage, snapshot.Dir(), false)
	if err != nil || len(out.Errors) != 0 || len(out.SkippedRules) != 0 || len(out.Paths.Skipped) != 0 {
		return
	}

	hitsByRel := make(map[string][]string)
	for _, hit := range out.Results {
		relPath, ok := snapshot.RepoRelPath(hit.Path)
		if !ok {
			continue
		}
		relPath = plan.dedup.canonicalPath(relPath)
		if ruleRel, found := idToRel[ruleSuffix(hit.CheckID)]; found {
			hitsByRel[ruleRel] = append(hitsByRel[ruleRel], relPath)
		}
	}
	plan.applyInterfileProbeResults(probedRel, hitsByRel)
}

type sizedFile struct {
	rel  string
	size int64
}

func partitionSnapshotFiles(snapshot *ingest.Snapshot) (large, small []string) {
	if snapshot == nil || snapshot.Root() == nil {
		return nil, nil
	}
	return partitionPlanFiles(snapshot, snapshot.Files)
}

func partitionPlanFiles(snapshot *ingest.Snapshot, files []string) (large, small []string) {
	if snapshot == nil || snapshot.Root() == nil {
		return nil, nil
	}
	root := snapshot.Root()
	var sizedLarge []sizedFile
	for _, rel := range files {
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
	fileKey  string // Large-file path whose remaining shards stop after an engine timeout.
}

func shardStagedRules(rules []stagedRule, shardCount int) [][]stagedRule {
	if shardCount > len(rules) {
		shardCount = len(rules)
	}
	ordered := slices.Clone(rules)
	slices.SortFunc(ordered, func(a, b stagedRule) int {
		if len(a.yamlBytes) != len(b.yamlBytes) {
			if len(a.yamlBytes) > len(b.yamlBytes) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.rel, b.rel)
	})
	groups := make([][]stagedRule, shardCount)
	loads := make([]int64, shardCount)
	for _, r := range ordered {
		target := 0
		for i := 1; i < len(loads); i++ {
			if loads[i] < loads[target] {
				target = i
			}
		}
		groups[target] = append(groups[target], r)
		loads[target] += int64(len(r.yamlBytes))
	}
	for i := range groups {
		slices.SortFunc(groups[i], func(a, b stagedRule) int {
			return strings.Compare(a.rel, b.rel)
		})
	}
	// Schedule lighter shards first so partial coverage before a timeout still
	// includes the lowest-cost rule groups.
	order := make([]int, len(groups))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if loads[a] != loads[b] {
			if loads[a] < loads[b] {
				return -1
			}
			return 1
		}
		return strings.Compare(groups[a][0].rel, groups[b][0].rel)
	})
	sorted := make([][]stagedRule, len(groups))
	for i, idx := range order {
		sorted[i] = groups[idx]
	}
	return sorted
}

func (a SinkAnalyzer) analyzeShardedPlan(ctx context.Context, snapshot *ingest.Snapshot, plan *snapshotScanPlan, largeFiles, smallFiles []string, jobs int) (_ Result, err error) {
	shardCount := min(jobs, 4)
	parent, err := a.stageParent()
	if err != nil {
		return Result{}, &FatalError{err}
	}
	stage, err := os.MkdirTemp(parent, "telltale-opengrep-*")
	if err != nil {
		return Result{}, &FatalError{err}
	}
	defer finishStage(stage, &err)

	// Partition rules per language so mixed-language repos never pair a Python-only
	// shard with a TypeScript large file (which would cause Opengrep to skip the file).
	rulesByLang := make(map[string][]stagedRule, 2)
	for _, r := range plan.stagedRules {
		rl := ruleLang(r.rel)
		rulesByLang[rl] = append(rulesByLang[rl], r)
	}
	shardDirsByLang := make(map[string][]string, len(rulesByLang))
	shardIdx := 0
	for _, rl := range []string{"python", "typescript"} {
		lrules := rulesByLang[rl]
		if len(lrules) == 0 {
			continue
		}
		groups := shardStagedRules(lrules, shardCount)
		dirs := make([]string, len(groups))
		for i, rules := range groups {
			dir := filepath.Join(stage, "shard-"+strconv.Itoa(shardIdx))
			shardIdx++
			unscoped := make([]stagedRule, len(rules))
			for j, r := range rules {
				unscoped[j] = stagedRule{rel: r.rel, yamlBytes: r.unscopedYAML}
			}
			if err := writeStagedRules(dir, unscoped); err != nil {
				return Result{}, &FatalError{err}
			}
			dirs[i] = dir
		}
		shardDirsByLang[rl] = dirs
	}

	var shardTasksByFile [][]scanTask
	for _, rel := range largeFiles {
		lang, ok := ingest.LanguageForPath(rel)
		if !ok {
			continue
		}
		rl := "typescript"
		if lang == "python" {
			rl = "python"
		}
		var fileTasks []scanTask
		for _, dir := range shardDirsByLang[rl] {
			fileTasks = append(fileTasks, scanTask{stageDir: dir, files: []string{rel}, fileKey: rel})
		}
		if len(fileTasks) > 0 {
			shardTasksByFile = append(shardTasksByFile, fileTasks)
		}
	}
	// Interleave shard ordinals across large files so lighter shards for every
	// file run first and a timeout can short-circuit a file's queued heavier shards.
	var tasks []scanTask
	for shardIdx := 0; ; shardIdx++ {
		added := false
		for _, fileTasks := range shardTasksByFile {
			if shardIdx < len(fileTasks) {
				tasks = append(tasks, fileTasks[shardIdx])
				added = true
			}
		}
		if !added {
			break
		}
	}
	if len(smallFiles) > 0 {
		allDir := filepath.Join(stage, "all")
		if err := writeStagedRules(allDir, plan.stagedRules); err != nil {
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
	shardAnalyzer := SinkAnalyzer{RunDir: a.RunDir, Jobs: 1, Semaphore: a.Semaphore, timeout: a.timeout}
	work := make(chan int, len(tasks))
	for i := range tasks {
		work <- i
	}
	close(work)

	var timeoutMu sync.Mutex
	timedOut := make(map[string]bool)
	hasTimedOut := func(key string) bool {
		if key == "" {
			return false
		}
		timeoutMu.Lock()
		defer timeoutMu.Unlock()
		return timedOut[key]
	}
	markTimedOut := func(key string) {
		if key == "" {
			return
		}
		timeoutMu.Lock()
		timedOut[key] = true
		timeoutMu.Unlock()
	}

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
				if hasTimedOut(task.fileKey) {
					continue
				}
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
				res, resErr := out.result(task.files, plan.canonicalRepoRel(snapshot.RepoRelPath))
				if resErr != nil {
					errs[idx] = resErr
					cancel()
					return
				}
				if task.fileKey != "" && resultTimedOut(res, task.fileKey) {
					markTimedOut(task.fileKey)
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
	return plan.expandResult(mergeResults(results)), nil
}

func resultTimedOut(result Result, file string) bool {
	for _, pe := range result.ParseErrors {
		if pe.Path == file && pe.Engine == "opengrep" && pe.Reason == "Timeout" {
			return true
		}
	}
	return false
}

func writeStagedRules(stageDir string, rules []stagedRule) error {
	rulesRoot := filepath.Join(stageDir, "rules")
	for _, r := range rules {
		dest := filepath.Join(rulesRoot, filepath.FromSlash(r.rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dest, r.yamlBytes, 0o600); err != nil {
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

func (a SinkAnalyzer) stagePlan(rules []stagedRule) (string, error) {
	parent, err := a.stageParent()
	if err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(parent, "telltale-opengrep-*")
	if err != nil {
		return "", err
	}
	if err := writeStagedRules(stage, rules); err != nil {
		return "", errors.Join(err, os.RemoveAll(stage))
	}
	return stage, nil
}

// stagePreflight stages only the fs_read rules (pruned to preflight fixtures),
// avoiding ~2 MiB of YAML parsing/compilation during preflight self-tests.
func (a SinkAnalyzer) stagePreflight() (string, error) {
	_, dataMap, err := loadEmbeddedRules()
	if err != nil {
		return "", err
	}
	preflightRules := make([]stagedRule, 0, 2)
	for _, rel := range []string{"python/fs_read.yaml", "typescript/fs_read.yaml"} {
		raw, ok := dataMap[rel]
		if !ok {
			continue
		}
		// Preflight fixtures contain only simple open() / fs.readFileSync(), zero sanitizers.
		pruned := pruneRuleYAML(rel, raw, scopeFlags{})
		preflightRules = append(preflightRules, stagedRule{rel: rel, yamlBytes: pruned})
	}
	return a.stagePlan(preflightRules)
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
	data, err := a.command(ctx, jobs, stage, 64<<20, partial, args...)
	if err != nil {
		return scanOutput{}, err
	}
	return decodeScan(data)
}

func (a SinkAnalyzer) command(ctx context.Context, weight int, stage string, limit int, partial bool, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.commandTimeout())
	defer cancel()
	if a.Semaphore != nil {
		release, err := a.Semaphore.Acquire(ctx, weight)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("%s timeout: %w", args[0], ctx.Err())
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		defer release()
	}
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
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGKILL {
			return nil, fmt.Errorf("%s killed (possible out of memory): %w", args[0], err)
		}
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
