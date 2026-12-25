package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

func scanAll(ctx context.Context, cfg sweepConfig, pipelines sweepPipelines, targets []targetSpec, spool string, stderr io.Writer) ([]repoSummary, error) {
	rows := make([]repoSummary, len(targets))
	jobs := make(chan int)
	group, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var workers sync.WaitGroup
	var publication sync.Mutex
	completed := 0
	var createdDirs []string
	defer func() {
		// Empty directories from a failed first publication can be removed;
		// completed reports intentionally survive cancellation and console errors.
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = os.Remove(createdDirs[i])
		}
	}()
	finish := func(row repoSummary, elapsed time.Duration) error {
		publication.Lock()
		defer publication.Unlock()
		if row.ReportFile != "" {
			dirs, err := mkdirAllTracked(cfg.outDir, 0700)
			createdDirs = append(createdDirs, dirs...)
			if err != nil {
				return err
			}
			destination := filepath.Join(cfg.outDir, row.ReportFile)
			if err := distinctAggregate(destination, cfg.audit.JSONPath); err != nil {
				return err
			}
			if err := report.Publish(group, []report.Artifact{{Name: "repository", Path: destination, SourcePath: filepath.Join(spool, row.ReportFile)}}, func() error { return group.Err() }); err != nil {
				return err
			}
		}
		completed++
		status := "complete"
		if row.Error != "" {
			status = row.Error
		} else if !row.CoverageComplete {
			status = "partial"
		}
		line := fmt.Sprintf("[%d/%d] %s (%.1fs) [%s]\n", completed, len(targets), row.Repository, elapsed.Seconds(), status)
		return report.WriteConsole(group, stderr, []byte(line))
	}
	for range min(cfg.workers, len(targets)) {
		workers.Go(func() {
			for i := range jobs {
				started := time.Now()
				repoCtx, stop := context.WithTimeout(group, cfg.timeout)
				row, err := scanRepo(group, repoCtx, cfg, pipelines, targets[i], i, spool)
				stop()
				if err != nil {
					cancel(err)
					return
				}
				if err := finish(row, time.Since(started)); err != nil {
					cancel(err)
					return
				}
				rows[i] = row
			}
		})
	}
dispatch:
	for i := range targets {
		select {
		case <-group.Done():
			break dispatch
		case jobs <- i:
		}
	}
	close(jobs)
	workers.Wait()
	return rows, context.Cause(group)
}

func hasOpengrepTimeout(errs []model.ParseError) bool {
	for _, e := range errs {
		if e.Engine == string(model.SourceOpengrep) && strings.Contains(strings.ToLower(e.Reason), "timeout") {
			return true
		}
	}
	return false
}

func hasOpengrepOutOfMemory(errs []model.ParseError) bool {
	for _, e := range errs {
		if e.Engine == string(model.SourceOpengrep) && strings.Contains(strings.ToLower(e.Reason), "outofmemory") {
			return true
		}
	}
	return false
}

func runPass2(ctx context.Context, pipeline audit.Pipeline, snap *ingest.Snapshot, repoName string, cfg config.Config) (res audit.Result, err error) {
	// Recover any Pass-2 panic locally so the valid Pass-1 report is preserved.
	defer func() {
		if recover() != nil {
			res = audit.Result{}
			err = errors.New("internal interfile audit failure")
		}
	}()
	return pipeline.ScanSnapshot(ctx, snap, repoName, cfg)
}

func scanRepo(parentCtx, repoCtx context.Context, cfg sweepConfig, pipelines sweepPipelines, target targetSpec, index int, spool string) (row repoSummary, fatal error) {
	name := filepath.Base(target.path)
	if name == "/" {
		name = "."
	}
	row = newSummary(name, index)
	// Keep a parser panic local to this repository. Its value can contain target data.
	defer func() {
		if recover() != nil {
			row = newSummary(name, index)
			row.Error = "internal audit failure"
		}
	}()
	if parentCtx.Err() != nil {
		return row, context.Cause(parentCtx)
	}
	dir, err := openTarget(target)
	if err != nil {
		row.Error = "cannot open local repository directory"
		return row, nil
	}
	defer func() { _ = dir.Close() }()
	// Keep the descriptor alive throughout ingest. The final "." is a directory
	// entry, so ingest can retain its own O_NOFOLLOW check on the root argument.
	repoPath := fmt.Sprintf("/proc/self/fd/%d/.", dir.Fd())
	snap, err := ingest.CreateSnapshotWithOptions(repoCtx, repoPath, ingest.Options{
		Languages: cfg.audit.Languages, IncludeBuild: cfg.audit.IncludeBuild,
	})
	if err != nil {
		if parentCtx.Err() != nil {
			return row, context.Cause(parentCtx)
		}
		row.Error = "static audit failed"
		if errors.Is(repoCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			row.Error = "timeout"
		}
		return row, nil
	}
	defer func() { fatal = errors.Join(fatal, snap.Close()) }()

	var winning audit.Result
	switch cfg.interfile {
	case interfileOff:
		passCfg := cfg.audit
		passCfg.Interfile = false
		winning, err = pipelines.intra.ScanSnapshot(repoCtx, snap, name, passCfg)
	case interfileOn:
		passCfg := cfg.audit
		passCfg.Interfile = true
		winning, err = pipelines.inter.ScanSnapshot(repoCtx, snap, name, passCfg)
	default:
		pass1Cfg := cfg.audit
		pass1Cfg.Interfile = false
		winning, err = pipelines.intra.ScanSnapshot(repoCtx, snap, name, pass1Cfg)
	}
	if err != nil {
		if parentCtx.Err() != nil {
			return row, context.Cause(parentCtx)
		}
		row.Error = "static audit failed"
		if errors.Is(repoCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			row.Error = "timeout"
		}
		return row, nil
	}
	if parentCtx.Err() != nil {
		return row, context.Cause(parentCtx)
	}
	if cfg.interfile == interfileOn {
		switch {
		case hasOpengrepTimeout(winning.Report.Coverage.ParseErrors):
			row.Error = "timeout"
			return row, nil
		case hasOpengrepOutOfMemory(winning.Report.Coverage.ParseErrors):
			row.Error = "static audit failed"
			return row, nil
		}
	}

	fallback := ""
	if cfg.interfile == interfileAuto && len(winning.Report.Coverage.AnalysisLimits.CrossFileHelperCalls) > 0 {
		if repoCtx.Err() != nil {
			if errors.Is(repoCtx.Err(), context.DeadlineExceeded) {
				fallback = "timeout"
			} else {
				fallback = "error"
			}
		} else {
			pass2Cfg := cfg.audit
			pass2Cfg.Interfile = true
			pass2, err2 := runPass2(repoCtx, pipelines.inter, snap, name, pass2Cfg)
			if parentCtx.Err() != nil {
				return row, context.Cause(parentCtx)
			}
			switch {
			case errors.Is(repoCtx.Err(), context.DeadlineExceeded) || errors.Is(err2, context.DeadlineExceeded):
				fallback = "timeout"
			case err2 == nil && repoCtx.Err() == nil && hasOpengrepTimeout(pass2.Report.Coverage.ParseErrors):
				fallback = "timeout"
			case err2 == nil && repoCtx.Err() == nil && hasOpengrepOutOfMemory(pass2.Report.Coverage.ParseErrors):
				fallback = "error"
			case err2 == nil && repoCtx.Err() == nil:
				winning = pass2
			default:
				fallback = "error"
			}
		}
	} else if repoCtx.Err() != nil {
		row = newSummary(name, index)
		row.Error = "timeout"
		return row, nil
	}

	row.summarize(&winning.Report)
	row.InterfileFallback = fallback
	if spool != "" {
		data, err := report.RenderJSON(&winning.Report, "")
		if err != nil {
			row = newSummary(name, index)
			row.Error = "invalid repository report"
			return row, nil
		}
		row.ReportFile = reportName(row.Repository, index)
		if err := os.WriteFile(filepath.Join(spool, row.ReportFile), data, 0600); err != nil {
			return row, fmt.Errorf("spool repository report: %w", err)
		}
	}
	if parentCtx.Err() != nil {
		return row, context.Cause(parentCtx)
	}
	return row, nil
}

// Compare directory entries after resolving parent aliases, never destination links.
func distinctAggregate(destination, aggregate string) error {
	if aggregate == "" {
		return nil
	}
	entry := func(path string) (string, error) {
		parent, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err != nil {
			return "", err
		}
		return filepath.Abs(filepath.Join(parent, filepath.Base(path)))
	}
	dest, err := entry(destination)
	if err != nil {
		return err
	}
	agg, err := entry(aggregate)
	if err != nil {
		return err
	}
	if dest == agg {
		return errors.New("report destinations must be distinct")
	}
	return nil
}
