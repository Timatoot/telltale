// Command telltale-sweep runs offline static audits of local checkouts.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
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

func run(ctx context.Context, args []string, stdout, stderr io.Writer, analyzer audit.Analyzer) int {
	cfg, err := parse(args)
	if err == nil {
		var code int
		switch {
		case cfg.HelpText != "":
			err = report.WriteConsole(ctx, stdout, []byte(cfg.HelpText))
		case cfg.audit.VersionOnly:
			err = report.WriteConsole(ctx, stdout, []byte("telltale-sweep "+version.Version+"\n"))
		default:
			code, err = sweep(ctx, cfg, stdout, analyzer)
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

func sweep(ctx context.Context, cfg sweepConfig, stdout io.Writer, analyzer audit.Analyzer) (_ int, err error) {
	paths, err := discover(ctx, cfg)
	if err != nil {
		return 2, err
	}
	if analyzer == nil {
		analyzer = opengrep.SinkAnalyzer{Interfile: cfg.audit.Interfile}
	}
	pipeline, err := audit.Preflight(ctx, analyzer)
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
	rows, err := scanAll(ctx, cfg, pipeline, paths, spool)
	if err != nil {
		return 2, err
	}
	return publish(ctx, cfg, stdout, rows, spool)
}
