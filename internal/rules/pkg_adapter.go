package rules

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

// PkgAdaptOptions supplies report context for adapting a public analyzer
// finding. Its zero value produces a static finding whose identity and
// metadata come from the finding and the static rule catalog.
type PkgAdaptOptions struct {
	// Origin selects static audit (default) or live runtime probe semantics.
	Origin model.Origin
	// Era is the negotiated or forced protocol era recorded on the finding.
	Era model.ProtocolEra
	// Path is the repository-relative POSIX source path used for static
	// fingerprints and synthesized locations.
	Path string
	// Endpoint is the canonical probe URL used for runtime fingerprints.
	Endpoint string
	// SurfaceID overrides linttypes.Finding.Surface in the report.
	SurfaceID string
	// ToolID optionally identifies the owning tool for report correlation.
	ToolID string
	// Location overrides the synthesized source location when non-nil.
	Location *model.Location
	// EvidenceSource overrides the source inferred from the rule ID.
	EvidenceSource model.EvidenceSource
	// Family supplies the finding family when the rule is not in the static catalog.
	Family model.Family
	// DeprecationMilestone records the SEP/RFC removal milestone when applicable.
	DeprecationMilestone string
	// Evidence appends caller-supplied evidence items after synthesized evidence.
	Evidence []model.EvidenceItem
	// Fingerprint overrides the computed deterministic fingerprint.
	Fingerprint string
	// Anchor overrides the fingerprint anchor. When empty, FieldPath (or Line
	// when no field path is present) identifies the finding.
	Anchor string
}

// AdaptPkgFinding converts one public analyzer finding into the canonical
// report model. Finding-provided metadata takes precedence; the static rule
// catalog fills missing family, severity, text, and CWE metadata. Output is
// deterministic for identical inputs.
func AdaptPkgFinding(f linttypes.Finding, opts PkgAdaptOptions) model.Finding {
	meta, inCatalog := lookupRule(f.RuleID)

	severity := model.Severity(f.Severity)
	if severity == "" {
		severity = meta.severity
	}
	family := meta.family
	if family == "" {
		family = opts.Family
	}
	cwe := slices.Clone(f.CWE)
	if len(cwe) == 0 && inCatalog {
		cwe = slices.Clone(meta.cwe)
	}
	if cwe == nil {
		cwe = []string{}
	}

	origin := opts.Origin
	if origin == "" {
		origin = model.OriginStatic
	}
	staticStatus, dynamicStatus, confidence := model.Proven, model.NotRun, model.ConfidenceHigh
	if !f.Deterministic {
		staticStatus, confidence = model.Suspected, model.ConfidenceMedium
	}
	if origin == model.OriginRuntime {
		staticStatus, dynamicStatus = model.None, model.Confirmed
	}

	surface := cmp.Or(opts.SurfaceID, f.Surface)
	toolID := opts.ToolID
	if toolID == "" && opts.SurfaceID == "" {
		toolID = f.Surface
	}

	var location *model.Location
	switch {
	case opts.Location != nil:
		loc := *opts.Location
		location = &loc
	case opts.Path != "" && f.Line > 0:
		location = &model.Location{Path: opts.Path, StartLine: f.Line, StartColumn: 1, EndLine: f.Line, EndColumn: 1}
	}

	fingerprint := opts.Fingerprint
	if fingerprint == "" {
		anchor := cmp.Or(opts.Anchor, pkgFindingAnchor(f))
		if origin == model.OriginRuntime {
			fingerprint = model.ProbeFingerprint(f.RuleID, opts.Endpoint, surface, anchor)
		} else {
			path := opts.Path
			if path == "" && location != nil {
				path = location.Path
			}
			fingerprint = model.Fingerprint(f.RuleID, path, surface, anchor)
		}
	}

	source := opts.EvidenceSource
	if source == "" {
		source = pkgEvidenceSource(f.RuleID)
	}
	evidence := make([]model.EvidenceItem, 0, len(opts.Evidence)+1)
	detail := cmp.Or(f.Detail, f.FieldPath, f.CheckID)
	if detail != "" || f.Excerpt != "" {
		evidence = append(evidence, model.EvidenceItem{
			Kind:            model.EvidenceObserved,
			Source:          source,
			Detail:          detail,
			RedactedExcerpt: f.Excerpt,
		})
	}
	evidence = append(evidence, opts.Evidence...)

	return model.Finding{
		ID:            f.RuleID,
		Fingerprint:   fingerprint,
		Origin:        origin,
		Family:        family,
		Title:         cmp.Or(f.Title, meta.title),
		Summary:       cmp.Or(f.Summary, meta.summary),
		Remediation:   cmp.Or(f.Remediation, meta.remediation),
		Severity:      severity,
		Confidence:    confidence,
		StaticStatus:  staticStatus,
		DynamicStatus: dynamicStatus,
		ToolID:        toolID,
		SurfaceID:     surface,
		Location:      location,
		Evidence:      evidence,
		Mappings: model.Mappings{
			CWE:      cwe,
			OWASP:    slices.Clone(f.OWASP),
			SpecRefs: slices.Clone(f.SpecRefs),
			CheckID:  f.CheckID,
		},
		Era:                  opts.Era,
		NormativeLevel:       model.NormativeLevel(f.NormativeLevel),
		DeprecationMilestone: opts.DeprecationMilestone,
	}
}

// AdaptPkgFindings adapts every finding and returns them in canonical report
// order (severity descending, then ID, then fingerprint) with deterministically
// sorted mappings and evidence. The input slice is never mutated.
func AdaptPkgFindings(findings []linttypes.Finding, opts PkgAdaptOptions) []model.Finding {
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, AdaptPkgFinding(f, opts))
	}
	report := model.ScanReport{Findings: out}
	report.Sort()
	return report.Findings
}

func pkgFindingAnchor(f linttypes.Finding) string {
	if f.FieldPath != "" {
		return f.FieldPath
	}
	if f.Line > 0 {
		return "line:" + strconv.Itoa(f.Line)
	}
	return ""
}

func pkgEvidenceSource(ruleID string) model.EvidenceSource {
	switch {
	case strings.HasPrefix(ruleID, "SCHEMA-"):
		return model.SourceSchemaLint
	case strings.HasPrefix(ruleID, "SKILL-"):
		return model.SourceSkillAudit
	case strings.HasPrefix(ruleID, "APP-"), strings.HasPrefix(ruleID, "EXT-"):
		return model.SourceAppAudit
	default:
		return model.SourceCLI
	}
}
