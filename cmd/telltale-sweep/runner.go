package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/report"
)

func scanAll(ctx context.Context, cfg sweepConfig, pipeline audit.Pipeline, targets []targetSpec, spool string) ([]repoSummary, error) {
	rows := make([]repoSummary, len(targets))
	jobs := make(chan int)
	group, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var workers sync.WaitGroup
	for range min(cfg.workers, len(targets)) {
		workers.Go(func() {
			for i := range jobs {
				repoCtx, stop := context.WithTimeout(group, cfg.timeout)
				row, err := scanRepo(repoCtx, cfg, pipeline, targets[i], i, spool)
				stop()
				if err != nil {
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

func scanRepo(ctx context.Context, cfg sweepConfig, pipeline audit.Pipeline, target targetSpec, index int, spool string) (row repoSummary, fatal error) {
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
	dir, err := openTarget(target)
	if err != nil {
		row.Error = "cannot open local repository directory"
		return row, nil
	}
	defer func() { _ = dir.Close() }()
	// Keep the descriptor alive throughout ingest. The final "." is a directory
	// entry, so ingest can retain its own O_NOFOLLOW check on the root argument.
	cfg.audit.RepoPath = fmt.Sprintf("/proc/self/fd/%d/.", dir.Fd())
	result, err := pipeline.Scan(ctx, cfg.audit, "")
	if err != nil {
		row.Error = "static audit failed"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			row.Error = "timeout"
		}
		return row, nil
	}
	defer func() { fatal = errors.Join(fatal, result.Snapshot.Close()) }()
	result.Report.Target.RepoName = name
	row.summarize(&result.Report)
	if spool != "" {
		data, err := report.RenderJSON(&result.Report, "")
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
	if ctx.Err() != nil {
		row = newSummary(name, index)
		row.Error = "timeout"
	}
	return row, nil
}
