// Package audit runs the shared static analysis of a local source snapshot.
package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/version"
	"github.com/Timatoot/telltale/pkg/skillaudit"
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

// WithAnalyzer returns a pipeline sharing this pipeline's preflighted engine version
// with a sibling analyzer configuration.
func (p Pipeline) WithAnalyzer(analyzer Analyzer) Pipeline {
	return Pipeline{analyzer: analyzer, version: p.version}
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
	res, err := p.ScanSnapshot(ctx, snap, repoName, cfg)
	if err != nil {
		return Result{}, err
	}
	owned = false // The caller closes the snapshot after rendering.
	return res, nil
}

// ScanSnapshot analyzes an already-ingested snapshot without taking ownership of closing it.
func (p Pipeline) ScanSnapshot(ctx context.Context, snap *ingest.Snapshot, repoName string, cfg config.Config) (Result, error) {
	if snap == nil {
		return Result{}, errors.New("nil snapshot")
	}
	sinks, err := p.analyzer.Analyze(ctx, snap)
	if err != nil {
		return Result{}, err
	}
	result, err := extract.ExtractWithMatches(ctx, snap, sinks.Matches)
	if err != nil {
		return Result{}, err
	}
	result.UnresolvedRegistrations = slices.DeleteFunc(result.UnresolvedRegistrations, func(gap model.UnresolvedRegistration) bool {
		return isScriptsPath(gap.Path)
	})
	result.MCPIndicators = slices.DeleteFunc(result.MCPIndicators, func(indicator facts.MCPIndicator) bool {
		return isScriptsPath(indicator.Registration.Path)
	})
	promoteZeroSurfaceCoverage(&result)
	slices.SortFunc(result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Reason, b.Reason))
	})
	eval := rules.EvaluateSurfaces(result.Tools, result.Resources, result.Matches, cfg.Verify)
	prompts, promptFindings, promptHypotheses := rules.EvaluatePromptsAndInstructions(result.Prompts, result.ServerInstructions, result.Matches, cfg.Verify)
	samplingFindings := rules.EvaluateSamplingIssues(result.SamplingIssues, result.Matches, cfg.Verify)
	uiFindings := evaluateAppUI(snap, &result)
	skillFindings, err := evaluateSkills(snap)
	if err != nil {
		return Result{}, err
	}
	chainFindings, chainCandidates := rules.EvaluateToolChains(
		result.Tools,
		result.StateWrites,
		result.StateReadsToSink,
		result.ToolCapabilities,
		cfg.Verify,
	)
	findings := slices.Concat(
		eval.Findings,
		promptFindings,
		rules.EvaluateTransports(result.Transports, cfg.Verify),
		rules.EvaluateOAuth(result.Transports, result.OAuthScopeDetected, result.OAuthConfigIssues, sinks.Matches, cfg.Verify),
		rules.EvaluateTransportAuthIssues(result.Transports, result.TransportAuthIssues, cfg.Verify),
		samplingFindings,
		uiFindings,
		skillFindings,
		chainFindings,
	)
	scan := model.ScanReport{
		Target:             model.Target{RepoName: repoName, Mode: "static", Languages: slices.Clone(snap.Languages)},
		SchemaVersion:      model.SchemaVersion,
		Tool:               model.Tool{Name: "telltale", Version: version.Version, RuntimeBackend: "none", OpengrepVersion: p.version, InterfileEnabled: cfg.Interfile},
		Inventory:          eval.Inventory,
		Resources:          eval.Resources,
		Prompts:            prompts,
		Transports:         result.Transports,
		ServerInstructions: result.ServerInstructions,
		Findings:           findings,
		ChainCandidates:    chainCandidates,
		Coverage: model.Coverage{
			FilesScanned: len(snap.Files) - len(sinks.FilesSkipped), FilesSkipped: slices.Concat(snap.FilesSkipped, sinks.FilesSkipped),
			ToolsDiscovered:         len(result.Tools),
			TransportsDiscovered:    len(result.Transports),
			ResourcesDiscovered:     len(eval.Resources),
			PromptsDiscovered:       len(prompts),
			ParseErrors:             slices.Concat(result.ParseErrors, sinks.ParseErrors),
			UnresolvedDescriptions:  result.UnresolvedDescriptions,
			UnresolvedRegistrations: result.UnresolvedRegistrations,
			AnalysisLimits: model.AnalysisLimits{
				CrossFileHelperCalls: result.CrossFileHelperCalls,
				EngineWarnings:       sinks.EngineWarnings,
			},
		},
	}
	coverageComplete := len(scan.Coverage.FilesSkipped) == 0 &&
		len(scan.Coverage.ParseErrors) == 0 &&
		len(scan.Coverage.UnresolvedRegistrations) == 0
	if len(result.Tools) == 0 && len(result.Resources) == 0 && len(result.Prompts) == 0 && !coverageComplete {
		scan.UnattributedLeads = collectUnattributedLeads(sinks.Matches, result.EnrichedCallees)
	}
	if !cfg.Verify {
		scan.ApplyPolicy(Policy(cfg))
	}
	hypotheses := slices.Concat(eval.Hypotheses, promptHypotheses)
	slices.SortFunc(hypotheses, func(a, b rules.VerificationHypothesis) int {
		return cmp.Or(cmp.Compare(a.SurfaceID, b.SurfaceID), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Fingerprint, b.Fingerprint), cmp.Compare(a.GuardReason, b.GuardReason), cmp.Compare(a.BinaryHint, b.BinaryHint), cmp.Compare(a.SinkHint, b.SinkHint))
	})
	return Result{Report: scan, Snapshot: snap, Hypotheses: hypotheses}, nil
}

func isScriptsPath(p string) bool {
	return strings.HasPrefix(p, "scripts/") || strings.Contains(p, "/scripts/")
}

// evaluateSkills runs pkg/skillaudit over every SKILL.md file copied into the
// snapshot, adapting findings with the pinned skill surface and location.
func evaluateSkills(snap *ingest.Snapshot) ([]model.Finding, error) {
	if snap == nil || snap.Root() == nil || len(snap.SkillFiles) == 0 {
		return nil, nil
	}
	var findings []model.Finding
	for _, rel := range snap.SkillFiles {
		content, err := snap.Root().ReadFile(rel)
		if err != nil {
			return nil, fmt.Errorf("read snapshot skill %q: %w", rel, err)
		}
		result := skillaudit.AuditSkill(rel, content, skillaudit.Options{})
		opts := rules.PkgAdaptOptions{
			Path:      rel,
			SurfaceID: "skill:" + rel,
			Family:    model.FamilySkillSecurity,
		}
		for _, lintFinding := range result.Findings {
			finding := rules.AdaptPkgFinding(lintFinding, opts)
			if finding.Location == nil {
				line := lintFinding.Line
				if line <= 0 {
					line = 1
				}
				finding.Location = &model.Location{
					Path: rel, StartLine: line, StartColumn: 1, EndLine: line, EndColumn: 1,
				}
			}
			findings = append(findings, finding)
		}
	}
	report := model.ScanReport{Findings: findings}
	report.Sort()
	return report.Findings, nil
}

func promoteZeroSurfaceCoverage(result *facts.Result) {
	if len(result.Tools) != 0 || len(result.Resources) != 0 || len(result.Prompts) != 0 || len(result.UnresolvedRegistrations) != 0 {
		return
	}
	if len(result.Transports) != 0 {
		loc := result.Transports[0].Location
		result.UnresolvedRegistrations = []model.UnresolvedRegistration{{
			Path: loc.Path, Line: loc.StartLine, Reason: "transport_without_surfaces",
		}}
		return
	}
	slices.SortFunc(result.MCPIndicators, func(a, b facts.MCPIndicator) int {
		x, y := a.Registration, b.Registration
		return cmp.Or(cmp.Compare(x.Reason, y.Reason), cmp.Compare(a.Key, b.Key), cmp.Compare(x.Path, y.Path), cmp.Compare(x.Line, y.Line))
	})
	result.MCPIndicators = slices.CompactFunc(result.MCPIndicators, func(a, b facts.MCPIndicator) bool {
		if a.Registration.Reason != b.Registration.Reason {
			return false
		}
		switch a.Registration.Reason {
		case facts.MCPUnsupportedFramework:
			return a.Key == b.Key
		case facts.MCPNoTools:
			return true
		default:
			return a.Registration.Path == b.Registration.Path
		}
	})
	for _, indicator := range result.MCPIndicators {
		result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, indicator.Registration)
	}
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
