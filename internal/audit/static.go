// Package audit runs the shared static analysis of a local source snapshot.
package audit

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/version"
)

type Analyzer interface {
	Preflight(context.Context) (string, error)
	Analyze(context.Context, *ingest.Snapshot) (opengrep.Result, error)
}

// Pipeline is ready for concurrent scans when its analyzer supports concurrent Analyze calls.
type Pipeline struct {
	analyzer Analyzer
	version  string
}

func Preflight(ctx context.Context, analyzer Analyzer) (Pipeline, error) {
	version, err := analyzer.Preflight(ctx)
	if err != nil {
		return Pipeline{}, err
	}
	return Pipeline{analyzer: analyzer, version: version}, nil
}

// Result owns its snapshot. Close it after the last consumer of source bytes finishes.
type Result struct {
	Report     model.ScanReport
	Snapshot   *ingest.Snapshot
	Hypotheses []rules.VerificationHypothesis
}

func (p Pipeline) Scan(ctx context.Context, cfg config.Config, tempParent string) (_ Result, err error) {
	repoName, err := repositoryName(cfg.RepoPath)
	if err != nil {
		return Result{}, err
	}
	snap, err := ingest.CreateSnapshotWithOptions(ctx, cfg.RepoPath, ingest.Options{
		Languages: cfg.Languages, IncludeBuild: cfg.IncludeBuild, TempParent: tempParent,
	})
	if err != nil {
		return Result{}, err
	}
	owned := true
	defer func() {
		if owned {
			err = errors.Join(err, snap.Close())
		}
	}()
	sinks, err := p.analyzer.Analyze(ctx, snap)
	if err != nil {
		return Result{}, err
	}
	result, err := extract.ExtractWithMatches(ctx, snap, sinks.Matches)
	if err != nil {
		return Result{}, err
	}
	eval := rules.EvaluateSurfaces(result.Tools, result.Resources, result.Matches, cfg.Verify)
	scan := model.ScanReport{
		Target:        model.Target{RepoName: repoName, Mode: "static", Languages: snap.Languages},
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: version.Version, RuntimeBackend: "none", OpengrepVersion: p.version, InterfileEnabled: cfg.Interfile},
		Inventory:     eval.Inventory,
		Resources:     eval.Resources,
		Transports:    result.Transports,
		Findings:      append(eval.Findings, rules.EvaluateTransports(result.Transports, cfg.Verify)...),
		Coverage: model.Coverage{
			FilesScanned: len(snap.Files) - len(sinks.FilesSkipped), FilesSkipped: slices.Concat(snap.FilesSkipped, sinks.FilesSkipped),
			ToolsDiscovered:         len(result.Tools),
			TransportsDiscovered:    len(result.Transports),
			ResourcesDiscovered:     len(eval.Resources),
			ParseErrors:             slices.Concat(result.ParseErrors, sinks.ParseErrors),
			UnresolvedDescriptions:  result.UnresolvedDescriptions,
			UnresolvedRegistrations: result.UnresolvedRegistrations,
			AnalysisLimits:          model.AnalysisLimits{CrossFileHelperCalls: result.CrossFileHelperCalls},
		},
	}
	if !cfg.Verify {
		scan.ApplyPolicy(Policy(cfg))
	}
	owned = false // The caller closes the snapshot after rendering.
	return Result{Report: scan, Snapshot: snap, Hypotheses: eval.Hypotheses}, nil
}

func Policy(cfg config.Config) model.Policy {
	return model.Policy{FailOn: model.Severity(cfg.FailOn), VerifiedOnly: cfg.VerifiedOnly, Strict: cfg.Strict, Verify: cfg.Verify}
}

func repositoryName(repoPath string) (string, error) {
	absPath, err := filepath.Abs(repoPath)
	if err != nil {
		return "", fmt.Errorf("resolve repository directory: %w", err)
	}
	name := filepath.Base(absPath)
	if name == string(filepath.Separator) {
		// A filesystem root has no directory name to expose in a report.
		name = "."
	}
	return name, nil
}
