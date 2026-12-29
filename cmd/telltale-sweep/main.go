// Command telltale-sweep runs offline static audits of local checkouts.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/version"
)

func main() {
	signal.Ignore(syscall.SIGPIPE)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	cancel()
	os.Exit(code)
}

type sweepAnalyzers struct {
	intra audit.Analyzer
	inter audit.Analyzer
}

type sweepPipelines struct {
	intra audit.Pipeline
	inter audit.Pipeline
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, analyzer audit.Analyzer) int {
	return runWithAnalyzers(ctx, args, stdout, stderr, sweepAnalyzers{intra: analyzer})
}

func runWithAnalyzers(ctx context.Context, args []string, stdout, stderr io.Writer, analyzers sweepAnalyzers) int {
	cfg, err := parse(args)
	if err == nil {
		var code int
		switch {
		case cfg.HelpText != "":
			err = report.WriteConsole(ctx, stdout, []byte(cfg.HelpText))
		case cfg.audit.VersionOnly:
			err = report.WriteConsole(ctx, stdout, []byte("telltale-sweep "+version.Version+"\n"))
		default:
			code, err = sweep(ctx, cfg, stdout, stderr, analyzers)
		}
		if err == nil {
			return code
		}
	}
	logCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer stop()
	_ = report.WriteConsole(logCtx, stderr, []byte("telltale-sweep: "+report.Sanitize(err.Error(), "", 4096)+"\n"))
	return 2
}

func workerJobs(cpus, workers int) int {
	return max(1, min(4, cpus/workers))
}

func preflightPipelines(ctx context.Context, mode interfileMode, workers int, analyzers sweepAnalyzers, limiter *opengrep.WeightedSemaphore) (sweepPipelines, error) {
	// Single injected analyzer (test hook): preflight once and share across passes.
	if analyzers.intra != nil && analyzers.inter == nil {
		p, err := audit.Preflight(ctx, analyzers.intra)
		if err != nil {
			return sweepPipelines{}, err
		}
		return sweepPipelines{intra: p, inter: p}, nil
	}
	jobs := workerJobs(runtime.NumCPU(), workers)
	// Default production analyzers: SinkAnalyzer{Interfile: true}.Preflight verifies
	// Opengrep version, intrafile fixtures, and interfile fixtures in one pass.
	if analyzers.intra == nil && analyzers.inter == nil {
		switch mode {
		case interfileOff:
			intra, err := audit.Preflight(ctx, opengrep.SinkAnalyzer{Jobs: jobs, Semaphore: limiter})
			if err != nil {
				return sweepPipelines{}, err
			}
			return sweepPipelines{intra: intra}, nil
		case interfileOn:
			inter, err := audit.Preflight(ctx, opengrep.SinkAnalyzer{Interfile: true, Jobs: jobs, Semaphore: limiter})
			if err != nil {
				return sweepPipelines{}, err
			}
			return sweepPipelines{inter: inter}, nil
		default:
			inter, err := audit.Preflight(ctx, opengrep.SinkAnalyzer{Interfile: true, Jobs: jobs, Semaphore: limiter})
			if err != nil {
				return sweepPipelines{}, err
			}
			return sweepPipelines{
				intra: inter.WithAnalyzer(opengrep.SinkAnalyzer{Jobs: jobs, Semaphore: limiter}),
				inter: inter,
			}, nil
		}
	}
	intraAnalyzer := analyzers.intra
	if intraAnalyzer == nil {
		intraAnalyzer = opengrep.SinkAnalyzer{Jobs: jobs, Semaphore: limiter}
	}
	interAnalyzer := analyzers.inter
	if interAnalyzer == nil {
		interAnalyzer = opengrep.SinkAnalyzer{Interfile: true, Jobs: jobs, Semaphore: limiter}
	}
	var pipelines sweepPipelines
	switch mode {
	case interfileOff:
		intra, err := audit.Preflight(ctx, intraAnalyzer)
		if err != nil {
			return sweepPipelines{}, err
		}
		pipelines.intra = intra
	case interfileOn:
		inter, err := audit.Preflight(ctx, interAnalyzer)
		if err != nil {
			return sweepPipelines{}, err
		}
		pipelines.inter = inter
	default:
		intra, err := audit.Preflight(ctx, intraAnalyzer)
		if err != nil {
			return sweepPipelines{}, err
		}
		inter, err := audit.Preflight(ctx, interAnalyzer)
		if err != nil {
			return sweepPipelines{}, err
		}
		pipelines.intra = intra
		pipelines.inter = inter
	}
	return pipelines, nil
}

func sweep(ctx context.Context, cfg sweepConfig, stdout, stderr io.Writer, analyzers sweepAnalyzers) (_ int, err error) {
	paths, err := discover(ctx, cfg)
	if err != nil {
		return 2, err
	}
	// Share one limiter across every repo worker and both pipelines so
	// --workers > NumCPU queues Opengrep invocations instead of oversubscribing.
	limiter := opengrep.NewWeightedSemaphore(runtime.NumCPU())
	pipelines, err := preflightPipelines(ctx, cfg.interfile, cfg.workers, analyzers, limiter)
	if err != nil {
		return 2, err
	}
	spool := ""
	if cfg.outDir != "" {
		spool, err = os.MkdirTemp("", "telltale-sweep-*")
		if err != nil {
			return 2, err
		}
		defer func() { err = errors.Join(err, os.RemoveAll(spool)) }()
	}
	rows, err := scanAll(ctx, cfg, pipelines, paths, spool, stderr)
	if err != nil {
		return 2, err
	}
	return publish(ctx, cfg, stdout, rows)
}
