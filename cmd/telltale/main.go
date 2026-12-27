package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/verify"
	"github.com/Timatoot/telltale/internal/version"
)

const (
	exitPass       = 0
	exitFatalError = 2
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == guardArg {
		os.Exit(cleanupGuardMain())
	}
	// Let stdout report EPIPE so publication can restore prior artifacts.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if isProbeInvocation(args) {
		return runProbe(args, stdout, stderr)
	}
	if isEvalInvocation(args) {
		return runEval(args, stdout, stderr)
	}
	return runAudit(args, stdout, stderr, nil, verify.Podman{})
}

func runAudit(args []string, stdout, stderr io.Writer, analyzer audit.Analyzer, runtime verify.Runtime) int {
	cfg, err := config.Parse(args)
	if err == nil {
		queryOutput := cfg.HelpText
		if cfg.VersionOnly {
			queryOutput = "telltale " + version.Version + "\n"
		}
		if queryOutput != "" {
			if _, err = io.WriteString(stdout, queryOutput); err == nil {
				return exitPass
			}
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "telltale: %s\n", report.Sanitize(err.Error(), "", 4096))
		return exitFatalError
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	abort := make(chan struct{})
	stopWatching := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-signals:
			cancel()
		case <-stopWatching:
			// Account for a signal queued before the publication commit.
			select {
			case <-signals:
				cancel()
			default:
			}
			return
		}
		select {
		case <-signals:
			close(abort)
		case <-stopWatching:
		}
	}()
	// Remain subscribed through rollback and backup cleanup.
	finishSignals := sync.OnceFunc(func() {
		close(stopWatching)
		<-done
	})
	defer finishSignals()
	noColor := cfg.NoColor || !terminalOutput(stdout)
	var output auditOutput
	var secrets report.RedactionSecrets
	if cfg.Verify {
		if _, ok := runtime.(verify.Podman); ok {
			runtime = verify.Podman{ContainerRuntime: sandbox.ContainerRuntime{Image: cfg.Image, SeccompMode: cfg.SeccompMode}}
		}
		output, secrets, err = prepareVerify(ctx, abort, cfg, analyzer, runtime, noColor)
	} else {
		output, secrets, err = prepareAudit(ctx, cfg, analyzer, noColor, nil)
	}
	if err == nil {
		err = report.Publish(ctx, output.artifacts, func() error {
			if err := report.WriteConsole(ctx, stdout, output.terminal); err != nil {
				return err
			}
			finishSignals()
			return ctx.Err()
		})
	}
	if err != nil {
		logCtx := ctx
		if interrupted := ctx.Err(); interrupted != nil {
			if !errors.Is(err, interrupted) {
				err = errors.Join(err, interrupted)
			}
			// stderr may share the same stalled consumer as stdout. Give the
			// diagnostic a bounded chance to reach a functioning descriptor.
			var stop context.CancelFunc
			logCtx, stop = context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
		}
		if len(secrets.Extra) == 0 {
			secrets.Extra = cfg.RedactedTargetEnvValues()
		}
		_ = report.WriteConsole(logCtx, stderr, []byte("telltale: "+secrets.Sanitize(err.Error(), 4096)+"\n"))
		return exitFatalError
	}
	return output.code
}

func prepareVerify(ctx context.Context, abort <-chan struct{}, cfg config.Config, analyzer audit.Analyzer, runtime verify.Runtime, noColor bool) (output auditOutput, secrets report.RedactionSecrets, err error) {
	secrets = report.RedactionSecrets{Extra: cfg.RedactedTargetEnvValues()}
	guard, err := startCleanupGuard(ctx)
	if err != nil {
		return auditOutput{}, secrets, err
	}
	defer func() { err = errors.Join(err, guard.close()) }()
	info, err := runtime.Preflight(ctx)
	if err != nil {
		return auditOutput{}, secrets, err
	}
	if _, err := guard.owner.Write([]byte{'A'}); err != nil {
		return auditOutput{}, secrets, err
	}
	orchestrator := verify.Orchestrator{Runtime: runtime, Info: info, RunID: guard.ID, RunDir: guard.Dir, Abort: abort}
	return prepareAudit(ctx, cfg, analyzer, noColor, &orchestrator)
}

func terminalOutput(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

type auditOutput struct {
	code      int
	terminal  []byte
	artifacts []report.Artifact
}

// Finish rendering and close the snapshot before publishing any results.
func prepareAudit(ctx context.Context, cfg config.Config, analyzer audit.Analyzer, noColor bool, orchestrator *verify.Orchestrator) (out auditOutput, secrets report.RedactionSecrets, err error) {
	secrets = report.RedactionSecrets{Extra: cfg.RedactedTargetEnvValues()}
	parent := ""
	if orchestrator != nil {
		parent = orchestrator.RunDir
	}
	if analyzer == nil {
		analyzer = opengrep.SinkAnalyzer{RunDir: parent, Interfile: cfg.Interfile}
	}
	pipeline, err := audit.Preflight(ctx, analyzer)
	if err != nil {
		return auditOutput{}, secrets, err
	}
	result, err := pipeline.Scan(ctx, cfg, parent)
	if err != nil {
		return auditOutput{}, secrets, err
	}
	defer func() { err = errors.Join(err, result.Snapshot.Close()) }()
	scan := result.Report
	if cfg.Interfile {
		for _, problem := range scan.Coverage.ParseErrors {
			if problem.Engine != string(model.SourceOpengrep) {
				continue
			}
			reason := strings.ToLower(problem.Reason)
			switch {
			case strings.Contains(reason, "timeout"):
				return auditOutput{}, secrets, errors.New("opengrep interfile timeout")
			case strings.Contains(reason, "outofmemory"):
				return auditOutput{}, secrets, errors.New("opengrep interfile ran out of memory")
			}
		}
	}
	if orchestrator != nil {
		scan.Target.Mode = "verify"
		scan.Target.Image = &model.Image{Ref: cfg.Image, ImageID: orchestrator.Info.ImageID()}
		scan.Tool.RuntimeBackend = "podman"
		scan.Tool.RuntimeVersion = &orchestrator.Info.Version
		for _, warning := range orchestrator.Info.EngineWarnings {
			if warning.Engine == "sandbox" {
				scan.Coverage.AnalysisLimits.EngineWarnings = append(scan.Coverage.AnalysisLimits.EngineWarnings, warning)
			}
		}
		if len(scan.Coverage.AnalysisLimits.EngineWarnings) > 0 {
			scan.Coverage.AnalysisLimits.EngineWarnings = model.SortEngineWarnings(scan.Coverage.AnalysisLimits.EngineWarnings)
		}
		verifySecrets, runErr := orchestrator.Run(ctx, cfg, &scan, result.Hypotheses)
		secrets.Canary, secrets.EnvCanary = verifySecrets.FSCanary, verifySecrets.EnvCanary
		if runErr != nil {
			return auditOutput{}, secrets, runErr
		}
		scan.ApplyPolicy(audit.Policy(cfg))
	}

	out = auditOutput{code: scan.Summary.AnalysisExitCode}
	out.terminal, err = report.RenderTerminalWithSecrets(&scan, secrets, noColor)
	if err != nil {
		return auditOutput{}, secrets, err
	}
	for _, format := range []struct {
		name, path string
		render     func(*model.ScanReport, report.RedactionSecrets) ([]byte, error)
	}{
		{"json", cfg.JSONPath, report.RenderJSONWithSecrets},
		{"sarif", cfg.SARIFPath, func(r *model.ScanReport, secrets report.RedactionSecrets) ([]byte, error) {
			return report.RenderSARIFWithSecrets(r, secrets, result.Snapshot.Root().FS())
		}},
		{"html", cfg.HTMLPath, report.RenderHTMLWithSecrets},
	} {
		if format.path == "" {
			continue
		}
		data, renderErr := format.render(&scan, secrets)
		if renderErr != nil {
			return auditOutput{}, secrets, fmt.Errorf("render %s report: %w", format.name, renderErr)
		}
		out.artifacts = append(out.artifacts, report.Artifact{Name: format.name, Path: format.path, Data: data})
	}
	return out, secrets, nil
}
