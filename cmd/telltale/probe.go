package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/probe"
	"github.com/Timatoot/telltale/internal/report"
)

type probeRunnerFunc func(context.Context, probe.Config) (*probe.Result, error)

type probeOutput struct {
	code      int
	terminal  []byte
	artifacts []report.Artifact
}

func isProbeInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "probe" {
		return true
	}
	return len(args) == 2 && args[0] == "help" && args[1] == "probe"
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	return runProbeWith(args, stdout, stderr, probe.Run)
}

func runProbeWith(args []string, stdout, stderr io.Writer, execute probeRunnerFunc) int {
	cfg, err := config.Parse(args)
	if err == nil && cfg.HelpText != "" {
		if _, err = io.WriteString(stdout, cfg.HelpText); err == nil {
			return exitPass
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "telltale: %s\n", report.Sanitize(err.Error(), "", 4096))
		return exitFatalError
	}
	if cfg.Probe == nil {
		_, _ = fmt.Fprintf(stderr, "telltale: probe configuration missing\n")
		return exitFatalError
	}
	secrets := report.RedactionSecrets{Extra: append(cfg.RedactedProbeSecrets(), cfg.RedactedTargetEnvValues()...)}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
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
		case <-stopWatching:
		}
	}()
	// Remain subscribed through rollback and backup cleanup.
	finishSignals := sync.OnceFunc(func() {
		close(stopWatching)
		<-done
	})
	defer finishSignals()

	if execute == nil {
		execute = probe.Run
	}
	noColor := cfg.NoColor || !terminalOutput(stdout)
	var output probeOutput
	result, runErr := execute(ctx, probe.Config{
		TargetURL:          cfg.Probe.TargetURL,
		Endpoint:           cfg.Probe.Endpoint,
		Era:                cfg.Probe.Era,
		ActiveConformance:  cfg.Probe.ActiveConformance,
		AllowPrivateTarget: cfg.Probe.AllowPrivateTarget,
		TokenA:             cfg.Probe.TokenA,
		TokenB:             cfg.Probe.TokenB,
		WrongAudToken:      cfg.Probe.WrongAudToken,
		TaskTool:           cfg.Probe.TaskTool,
		TaskSampleCount:    cfg.Probe.TaskSampleCount,
		ElicitationTool:    cfg.Probe.ElicitationTool,
		WebhookListen:      cfg.Probe.WebhookListen,
		WebhookCallbackURL: cfg.Probe.WebhookCallbackURL,
		WebhookTLSCert:     cfg.Probe.WebhookTLSCert,
		WebhookTLSKey:      cfg.Probe.WebhookTLSKey,
		H2Stdio:            cfg.Probe.H2Stdio,
		UnsafeHostStdio:    cfg.Probe.UnsafeHostStdio,
		Image:              cfg.Image,
		RunCmd:             cfg.RunCmd,
		RunCmdArgv:         append([]string(nil), cfg.RunCmdArgv...),
		TargetEnv:          append([]config.EnvVar(nil), cfg.TargetEnv...),
		StdioCmd:           cfg.Probe.StdioCmd,
		StdioCmdArgv:       append([]string(nil), cfg.Probe.StdioCmdArgv...),
		RequestTimeout:     cfg.Timeout,
		ProbeBudget:        cfg.Probe.ProbeBudget,
		Policy: model.Policy{
			FailOn:       model.Severity(cfg.FailOn),
			VerifiedOnly: cfg.VerifiedOnly,
			Strict:       cfg.Strict,
		},
	})
	if runErr == nil && (result == nil || result.Report == nil) {
		runErr = errors.New("probe runner returned no report")
	}
	if result != nil && len(result.RedactionSecrets) > 0 {
		secrets.Extra = append(secrets.Extra, result.RedactionSecrets...)
	}
	if runErr == nil {
		output, err = prepareProbeOutput(result.Report, cfg, secrets, noColor)
	}
	if err == nil {
		err = runErr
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
			var stop context.CancelFunc
			logCtx, stop = context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
		}
		_ = report.WriteConsole(logCtx, stderr, []byte("telltale: "+secrets.Sanitize(err.Error(), 4096)+"\n"))
		return exitFatalError
	}
	return output.code
}

func prepareProbeOutput(scan *model.ScanReport, cfg config.Config, secrets report.RedactionSecrets, noColor bool) (probeOutput, error) {
	out := probeOutput{code: scan.Summary.AnalysisExitCode}
	var err error
	out.terminal, err = report.RenderTerminalWithSecrets(scan, secrets, noColor)
	if err != nil {
		return probeOutput{}, err
	}
	for _, format := range []struct {
		name, path string
		render     func(*model.ScanReport, report.RedactionSecrets) ([]byte, error)
	}{
		{"json", cfg.JSONPath, report.RenderJSONWithSecrets},
		{"sarif", cfg.SARIFPath, func(r *model.ScanReport, secrets report.RedactionSecrets) ([]byte, error) {
			return report.RenderSARIFWithSecrets(r, secrets, nil)
		}},
		{"html", cfg.HTMLPath, report.RenderHTMLWithSecrets},
	} {
		if format.path == "" {
			continue
		}
		data, err := format.render(scan, secrets)
		if err != nil {
			return probeOutput{}, fmt.Errorf("render %s report: %w", format.name, err)
		}
		out.artifacts = append(out.artifacts, report.Artifact{Name: format.name, Path: format.path, Data: data})
	}
	return out, nil
}
