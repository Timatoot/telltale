package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	evalpkg "github.com/Timatoot/telltale/internal/eval"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/verify"
)

type evalOutput struct {
	code      int
	terminal  []byte
	artifacts []report.Artifact
}

type evalExecutor func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error)

func isEvalInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "eval" {
		return true
	}
	return len(args) == 2 && args[0] == "help" && args[1] == "eval"
}

func runEval(args []string, stdout, stderr io.Writer) int {
	return runEvalWith(args, stdout, stderr, nil, nil)
}

func runEvalWith(args []string, stdout, stderr io.Writer, runtime verify.Runtime, execute evalExecutor) int {
	cfg, err := config.Parse(args)
	if err == nil && cfg.HelpText != "" {
		if _, writeErr := io.WriteString(stdout, cfg.HelpText); writeErr == nil {
			return exitPass
		}
		err = errors.New("write help output")
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "telltale: %s\n", report.Sanitize(err.Error(), "", 4096))
		return exitFatalError
	}
	if cfg.Eval == nil {
		_, _ = fmt.Fprintf(stderr, "telltale: eval configuration missing\n")
		return exitFatalError
	}
	secrets := report.RedactionSecrets{
		Extra: append(slices.Clone(cfg.RedactedEvalSecrets()), cfg.RedactedTargetEnvValues()...),
	}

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

	noColor := cfg.NoColor || !terminalOutput(stdout)
	var output evalOutput
	guard, guardErr := startCleanupGuard(ctx)
	if guardErr != nil {
		err = guardErr
	} else {
		if execute == nil {
			execute = defaultEvalExecution
		}
		var result evalpkg.Result
		result, err = execute(ctx, cfg, guard, runtime)
		mergeEvalSecrets(&secrets, result.Secrets)
		if closeErr := guard.close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		if err == nil {
			if result.Report == nil {
				err = errors.New("eval runner returned no report")
			} else {
				output, err = prepareEvalOutput(result.Report, cfg, secrets, noColor)
			}
		}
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
		if len(secrets.Extra) == 0 {
			secrets.Extra = append(slices.Clone(cfg.RedactedEvalSecrets()), cfg.RedactedTargetEnvValues()...)
		}
		_ = report.WriteConsole(logCtx, stderr, []byte("telltale: "+secrets.Sanitize(err.Error(), 4096)+"\n"))
		return exitFatalError
	}
	return output.code
}

func defaultEvalExecution(ctx context.Context, cfg config.Config, guard *cleanupGuard, runtime verify.Runtime) (evalpkg.Result, error) {
	if runtime == nil {
		runtime = verify.Podman{ContainerRuntime: sandbox.ContainerRuntime{Image: cfg.Image, SeccompMode: cfg.SeccompMode}}
	}
	info, err := runtime.Preflight(ctx)
	if err != nil {
		return evalpkg.Result{}, err
	}
	if _, err := guard.owner.Write([]byte{'A'}); err != nil {
		return evalpkg.Result{}, err
	}
	runner := &evalpkg.Runner{
		Runtime: runtime,
		Info:    info,
		RunID:   guard.ID,
		RunDir:  guard.Dir,
	}
	return runner.Run(ctx, cfg)
}

func mergeEvalSecrets(dst *report.RedactionSecrets, src report.RedactionSecrets) {
	if dst == nil {
		return
	}
	if src.Canary != "" {
		if dst.Canary == "" {
			dst.Canary = src.Canary
		} else if dst.Canary != src.Canary {
			addEvalExtra(dst, []string{src.Canary})
		}
	}
	if src.EnvCanary != "" {
		if dst.EnvCanary == "" {
			dst.EnvCanary = src.EnvCanary
		} else if dst.EnvCanary != src.EnvCanary {
			addEvalExtra(dst, []string{src.EnvCanary})
		}
	}
	addEvalExtra(dst, src.Extra)
}

func addEvalExtra(secrets *report.RedactionSecrets, values []string) {
	for _, value := range values {
		if value == "" || slices.Contains(secrets.Extra, value) {
			continue
		}
		secrets.Extra = append(secrets.Extra, value)
	}
}

func prepareEvalOutput(scan *model.ScanReport, cfg config.Config, secrets report.RedactionSecrets, noColor bool) (evalOutput, error) {
	out := evalOutput{code: scan.Summary.AnalysisExitCode}
	var err error
	out.terminal, err = report.RenderTerminalWithSecrets(scan, secrets, noColor)
	if err != nil {
		return evalOutput{}, err
	}
	var snapshot fs.FS
	if cfg.SARIFPath != "" {
		snapshot, err = evalSARIFSnapshot(scan)
		if err != nil {
			return evalOutput{}, fmt.Errorf("render sarif report: %w", err)
		}
	}
	for _, format := range []struct {
		name, path string
		render     func(*model.ScanReport, report.RedactionSecrets) ([]byte, error)
	}{
		{"json", cfg.JSONPath, report.RenderJSONWithSecrets},
		{"sarif", cfg.SARIFPath, func(r *model.ScanReport, secrets report.RedactionSecrets) ([]byte, error) {
			return report.RenderSARIFWithSecrets(r, secrets, snapshot)
		}},
		{"html", cfg.HTMLPath, report.RenderHTMLWithSecrets},
	} {
		if format.path == "" {
			continue
		}
		data, renderErr := format.render(scan, secrets)
		if renderErr != nil {
			return evalOutput{}, fmt.Errorf("render %s report: %w", format.name, renderErr)
		}
		out.artifacts = append(out.artifacts, report.Artifact{Name: format.name, Path: format.path, Data: data})
	}
	return out, nil
}

const (
	maxEvalSARIFLines         = 200_000
	maxEvalSARIFLineCols      = 65_536
	maxEvalSARIFSnapshotBytes = 8 << 20
)

// evalSARIFSnapshot supplies ASCII placeholder lines long enough to convert
// the report's recorded byte columns without reading a host checkout. Only
// referenced lines are padded to their required column width, and hard bounds
// prevent untrusted report coordinates from causing excessive allocation.
func evalSARIFSnapshot(scan *model.ScanReport) (fs.FS, error) {
	type bounds struct {
		maxLine  int
		lineCols map[int]int
	}
	required := make(map[string]*bounds)
	for _, finding := range scan.Findings {
		location := finding.Location
		if location == nil || !fs.ValidPath(location.Path) {
			continue
		}
		if location.StartLine < 1 || location.EndLine < location.StartLine ||
			location.StartColumn < 1 || location.EndColumn < 1 ||
			location.EndLine > maxEvalSARIFLines ||
			location.StartColumn > maxEvalSARIFLineCols || location.EndColumn > maxEvalSARIFLineCols {
			return nil, errors.New("SARIF source location exceeds snapshot bounds")
		}
		entry := required[location.Path]
		if entry == nil {
			entry = &bounds{lineCols: make(map[int]int)}
			required[location.Path] = entry
		}
		if location.EndLine > entry.maxLine {
			entry.maxLine = location.EndLine
		}
		if location.StartColumn > entry.lineCols[location.StartLine] {
			entry.lineCols[location.StartLine] = location.StartColumn
		}
		if location.EndColumn > entry.lineCols[location.EndLine] {
			entry.lineCols[location.EndLine] = location.EndColumn
		}
	}
	snapshot := make(evalSnapshot, len(required))
	totalBytes := 0
	for path, entry := range required {
		fileBytes := entry.maxLine // one byte per line separator
		for _, cols := range entry.lineCols {
			fileBytes += cols
		}
		if fileBytes > maxEvalSARIFSnapshotBytes || totalBytes > maxEvalSARIFSnapshotBytes-fileBytes {
			return nil, errors.New("SARIF placeholder snapshot exceeds memory budget")
		}
		totalBytes += fileBytes

		var buf bytes.Buffer
		buf.Grow(fileBytes)
		for lineNo := 1; lineNo <= entry.maxLine; lineNo++ {
			if cols := entry.lineCols[lineNo]; cols > 0 {
				buf.Write(bytes.Repeat([]byte(" "), cols))
			}
			if lineNo < entry.maxLine {
				buf.WriteByte('\n')
			}
		}
		snapshot[path] = buf.Bytes()
	}
	return snapshot, nil
}

type evalSnapshot map[string][]byte

func (s evalSnapshot) Open(name string) (fs.File, error) {
	data, ok := s[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &evalSnapshotFile{name: name, reader: bytes.NewReader(data)}, nil
}

type evalSnapshotFile struct {
	name   string
	reader *bytes.Reader
}

func (f *evalSnapshotFile) Stat() (fs.FileInfo, error) {
	return evalSnapshotInfo{name: f.name, size: int64(f.reader.Len())}, nil
}

func (f *evalSnapshotFile) Read(p []byte) (int, error) { return f.reader.Read(p) }
func (f *evalSnapshotFile) Close() error               { return nil }

type evalSnapshotInfo struct {
	name string
	size int64
}

func (i evalSnapshotInfo) Name() string       { return i.name }
func (i evalSnapshotInfo) Size() int64        { return i.size }
func (i evalSnapshotInfo) Mode() fs.FileMode  { return 0o444 }
func (i evalSnapshotInfo) ModTime() time.Time { return time.Time{} }
func (i evalSnapshotInfo) IsDir() bool        { return false }
func (i evalSnapshotInfo) Sys() any           { return nil }
