// Package eval contains the opt-in Stage 2 networked evaluation harness.
// It is compile-time isolated from all offline packages.
package eval

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

// MaxScanReportBytes bounds any loaded Canonical JSON ScanReport.
const MaxScanReportBytes = 32 << 20

// LoadScanReport reads, validates, and clones a Canonical JSON ScanReport for
// mutable Stage 2 updates. Only regular files (never symlinks or special files)
// up to 32 MiB are accepted. Schema 1.2 reports are upgraded in memory to 1.3.
// The report target mode must be "static" or "verify".
func LoadScanReport(path string) (*model.ScanReport, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("report path must not be empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect report file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("report path must be a regular file")
	}
	if info.Size() > MaxScanReportBytes {
		return nil, errors.New("report exceeds 32 MiB limit")
	}
	file, err := os.Open(path) //nolint:gosec // User-supplied report path, validated as a regular file below.
	if err != nil {
		return nil, fmt.Errorf("open report file: %w", err)
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		_ = file.Close()
		return nil, errors.New("report path must be a regular file")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, MaxScanReportBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.New("read report file")
	}
	if len(data) > MaxScanReportBytes {
		return nil, errors.New("report exceeds 32 MiB limit")
	}

	var report model.ScanReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse report JSON: %w", err)
	}
	switch report.SchemaVersion {
	case model.SchemaVersion:
	case "1.2":
		report.SchemaVersion = model.SchemaVersion
	default:
		return nil, errors.New("unsupported report schema_version: expected 1.2 or 1.3")
	}
	if report.Target.Mode != "static" && report.Target.Mode != "verify" {
		return nil, errors.New("unsupported report target mode: expected static or verify")
	}
	return cloneScanReport(&report), nil
}

func cloneScanReport(in *model.ScanReport) *model.ScanReport {
	out := *in
	if in.Tool.RuntimeVersion != nil {
		version := *in.Tool.RuntimeVersion
		out.Tool.RuntimeVersion = &version
	}
	out.Target.Languages = slices.Clone(in.Target.Languages)
	if in.Target.Image != nil {
		image := *in.Target.Image
		out.Target.Image = &image
	}
	out.Coverage.FilesSkipped = slices.Clone(in.Coverage.FilesSkipped)
	out.Coverage.ParseErrors = slices.Clone(in.Coverage.ParseErrors)
	out.Coverage.UnresolvedRegistrations = slices.Clone(in.Coverage.UnresolvedRegistrations)
	out.Coverage.UnresolvedDescriptions = slices.Clone(in.Coverage.UnresolvedDescriptions)
	if in.Coverage.RuntimeCoverage != nil {
		runtime := *in.Coverage.RuntimeCoverage
		runtime.StaticOnlyTools = slices.Clone(in.Coverage.StaticOnlyTools)
		runtime.RuntimeOnlyTools = slices.Clone(in.Coverage.RuntimeOnlyTools)
		runtime.AmbiguousJoins = slices.Clone(in.Coverage.AmbiguousJoins)
		out.Coverage.RuntimeCoverage = &runtime
	}
	out.Coverage.AnalysisLimits.CrossFileHelperCalls = slices.Clone(in.Coverage.AnalysisLimits.CrossFileHelperCalls)
	out.Coverage.AnalysisLimits.EngineWarnings = slices.Clone(in.Coverage.AnalysisLimits.EngineWarnings)

	out.Inventory = slices.Clone(in.Inventory)
	for i := range out.Inventory {
		tool := &out.Inventory[i]
		tool.DeclarationLocation = cloneLocation(tool.DeclarationLocation)
		tool.SourceLocation = cloneLocation(tool.SourceLocation)
		tool.DeclaredTitle = cloneStringPtr(tool.DeclaredTitle)
		tool.DeclaredDescription = cloneStringPtr(tool.DeclaredDescription)
		tool.LiveDescription = cloneStringPtr(tool.LiveDescription)
		tool.RawInputSchema = slices.Clone(tool.RawInputSchema)
		tool.RawOutputSchema = slices.Clone(tool.RawOutputSchema)
		tool.Parameters = slices.Clone(tool.Parameters)
		for j := range tool.Parameters {
			tool.Parameters[j].Description = cloneStringPtr(tool.Parameters[j].Description)
		}
		tool.Annotations.Title = cloneStringPtr(tool.Annotations.Title)
		tool.Annotations.ReadOnlyHint = cloneBoolPtr(tool.Annotations.ReadOnlyHint)
		tool.Annotations.DestructiveHint = cloneBoolPtr(tool.Annotations.DestructiveHint)
		tool.Annotations.OpenWorldHint = cloneBoolPtr(tool.Annotations.OpenWorldHint)
		tool.InferredSinks = slices.Clone(tool.InferredSinks)
	}

	out.Resources = slices.Clone(in.Resources)
	for i := range out.Resources {
		resource := &out.Resources[i]
		if resource.ParameterTypes != nil {
			resource.ParameterTypes = maps.Clone(resource.ParameterTypes)
		}
		resource.SourceLocation = cloneLocation(resource.SourceLocation)
		resource.Parameters = slices.Clone(resource.Parameters)
		resource.InferredSinks = slices.Clone(resource.InferredSinks)
	}

	out.Prompts = slices.Clone(in.Prompts)
	for i := range out.Prompts {
		prompt := &out.Prompts[i]
		prompt.DeclarationLocation = cloneLocation(prompt.DeclarationLocation)
		prompt.DeclaredTitle = cloneStringPtr(prompt.DeclaredTitle)
		prompt.TemplateLiterals = slices.Clone(prompt.TemplateLiterals)
		prompt.SourceLocation = cloneLocation(prompt.SourceLocation)
		prompt.DeclaredDescription = cloneStringPtr(prompt.DeclaredDescription)
		prompt.Arguments = slices.Clone(prompt.Arguments)
		for j := range prompt.Arguments {
			prompt.Arguments[j].Description = cloneStringPtr(prompt.Arguments[j].Description)
		}
		prompt.InferredSinks = slices.Clone(prompt.InferredSinks)
	}

	out.Transports = slices.Clone(in.Transports)
	for i := range out.Transports {
		out.Transports[i].BindHost = cloneStringPtr(out.Transports[i].BindHost)
	}

	out.ServerInstructions = slices.Clone(in.ServerInstructions)

	out.Findings = slices.Clone(in.Findings)
	for i := range out.Findings {
		finding := &out.Findings[i]
		finding.Location = cloneLocation(finding.Location)
		if finding.DynamicReason != nil {
			reason := *finding.DynamicReason
			finding.DynamicReason = &reason
		}
		if finding.BehavioralAnomaly != nil {
			anomaly := *finding.BehavioralAnomaly
			finding.BehavioralAnomaly = &anomaly
		}
		finding.Evidence = slices.Clone(finding.Evidence)
		finding.Mappings.CWE = slices.Clone(finding.Mappings.CWE)
		finding.Mappings.OWASP = slices.Clone(finding.Mappings.OWASP)
		finding.Mappings.SpecRefs = slices.Clone(finding.Mappings.SpecRefs)
	}

	out.UnattributedLeads = slices.Clone(in.UnattributedLeads)
	out.ChainCandidates = slices.Clone(in.ChainCandidates)
	for i := range out.ChainCandidates {
		out.ChainCandidates[i].ProducerTools = slices.Clone(out.ChainCandidates[i].ProducerTools)
		out.ChainCandidates[i].TrifectaBits = slices.Clone(out.ChainCandidates[i].TrifectaBits)
	}
	if in.EvalSummary != nil {
		summary := *in.EvalSummary
		summary.DependencyEdges = slices.Clone(in.EvalSummary.DependencyEdges)
		out.EvalSummary = &summary
	}
	out.Summary.CountsBySeverity = maps.Clone(in.Summary.CountsBySeverity)
	out.Summary.CountsByStaticStatus = maps.Clone(in.Summary.CountsByStaticStatus)
	out.Summary.CountsByDynamicStatus = maps.Clone(in.Summary.CountsByDynamicStatus)
	return &out
}

func cloneLocation(location *model.Location) *model.Location {
	if location == nil {
		return nil
	}
	cloned := *location
	return &cloned
}

func cloneStringPtr(value *string) *string {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func cloneBoolPtr(value *bool) *bool {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}
