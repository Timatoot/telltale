// Package probe orchestrates live `telltale probe` checks over rawprobe and
// assembles canonical Schema 1.3 probe reports.
package probe

import (
	"context"
	"slices"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/version"
)

// Status is the recorded outcome of a scheduled probe check.
type Status string

const (
	StatusCompleted    Status = "completed"
	StatusSkippedOptIn Status = "skipped_opt_in"
	StatusInconclusive Status = "inconclusive"
)

// Check is a scheduled probe check. RequiresOptIn gates state-creating or
// mutating checks behind --active-conformance; RequiresPrincipalB gates
// multi-tenant differential checks behind --token-b; RequiresDiscovery marks
// checks that depend on a completed server/discover or initialize handshake
// and cannot execute against an auth-challenged (HTTP 401) endpoint.
type Check struct {
	Name               string
	CheckID            string
	RequiresOptIn      bool
	RequiresPrincipalB bool
	RequiresDiscovery  bool
	Run                func(*CheckContext) CheckResult
}

// CheckContext is the bounded context supplied to one scheduled check.
type CheckContext struct {
	context.Context
	Client             *rawprobe.Client
	Negotiation        rawprobe.EraNegotiation
	Era                model.ProtocolEra
	Endpoint           string
	TargetURL          string
	ActiveConformance  bool
	TokenA             string
	TokenB             string
	WrongAudToken      string
	TaskTool           string
	TaskSampleCount    int
	ElicitationTool    string
	WebhookListen      string
	WebhookCallbackURL string
	WebhookTLSCert     string
	WebhookTLSKey      string

	oauthCache *oauthMemo
}

// HasTokenA reports whether Principal A credentials were supplied.
func (c *CheckContext) HasTokenA() bool { return c != nil && c.TokenA != "" }

// HasTokenB reports whether Principal B credentials were supplied.
func (c *CheckContext) HasTokenB() bool { return c != nil && c.TokenB != "" }

// CheckResult carries one scheduled check's status, optional observation, and
// findings. Findings confirmed before a later sub-probe is inconclusive are
// preserved.
type CheckResult struct {
	Name             string
	CheckID          string
	Status           Status
	Detail           string
	Findings         []model.Finding
	RedactionSecrets []string
}

// ProbeReportBuilder deterministically assembles a probe-mode ScanReport.
type ProbeReportBuilder struct {
	Endpoint     string
	ProtocolEra  model.ProtocolEra
	Results      []CheckResult
	Inconclusive bool
}

// AddResult appends one scheduled check result.
func (b *ProbeReportBuilder) AddResult(result CheckResult) {
	b.Results = append(b.Results, result)
}

// HasInconclusive reports whether any check or negotiation was inconclusive.
func (b *ProbeReportBuilder) HasInconclusive() bool {
	if b.Inconclusive {
		return true
	}
	for _, result := range b.Results {
		if result.Status == StatusInconclusive {
			return true
		}
	}
	return false
}

// Build returns an owned, sorted Schema 1.3 probe report with policy applied.
func (b *ProbeReportBuilder) Build(policy model.Policy) *model.ScanReport {
	report := &model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool: model.Tool{
			Name:           "telltale",
			Version:        version.Version,
			RuntimeBackend: "none",
		},
		Target: model.Target{
			Mode:        "probe",
			Languages:   []string{},
			Endpoint:    b.Endpoint,
			ProtocolEra: b.ProtocolEra,
		},
		Coverage: model.Coverage{
			FilesSkipped:            []model.SkippedFile{},
			ParseErrors:             []model.ParseError{},
			UnresolvedRegistrations: []model.UnresolvedRegistration{},
			UnresolvedDescriptions:  []model.UnresolvedDescription{},
		},
		Inventory:  []model.ToolFact{},
		Resources:  []model.ResourceFact{},
		Transports: []model.TransportFact{},
		Findings:   []model.Finding{},
	}

	for _, result := range b.Results {
		if result.Status != StatusCompleted && result.Status != StatusInconclusive {
			continue
		}
		for _, input := range result.Findings {
			finding := cloneFinding(input)
			finding.Origin = model.OriginRuntime
			finding.StaticStatus = model.None
			finding.DynamicStatus = model.Confirmed
			if finding.Confidence == "" {
				finding.Confidence = model.ConfidenceHigh
			}
			if finding.Era == "" {
				finding.Era = b.ProtocolEra
			}
			if finding.Mappings.CWE == nil {
				finding.Mappings.CWE = []string{}
			}
			if finding.Evidence == nil {
				finding.Evidence = []model.EvidenceItem{}
			}
			if finding.Fingerprint == "" {
				finding.Fingerprint = model.ProbeFingerprint(finding.ID, b.Endpoint, finding.Surface(), "")
			}
			report.Findings = append(report.Findings, finding)
		}
	}
	report.Sort()

	applyPolicy := policy
	applyPolicy.Strict = false
	report.ApplyPolicy(applyPolicy)

	inconclusive := b.HasInconclusive()
	summary := report.Summary
	summary.CoverageComplete = !inconclusive
	switch {
	case !summary.PolicyPassed:
		summary.AnalysisExitCode = 1
	case policy.Strict && inconclusive:
		summary.AnalysisExitCode = 3
	default:
		summary.AnalysisExitCode = 0
	}
	report.Summary = summary
	return report
}

func cloneFinding(input model.Finding) model.Finding {
	finding := input
	finding.Mappings.CWE = slices.Clone(input.Mappings.CWE)
	finding.Mappings.OWASP = slices.Clone(input.Mappings.OWASP)
	finding.Mappings.SpecRefs = slices.Clone(input.Mappings.SpecRefs)
	finding.Evidence = slices.Clone(input.Evidence)
	if input.DynamicReason != nil {
		reason := *input.DynamicReason
		finding.DynamicReason = &reason
	}
	if input.Location != nil {
		location := *input.Location
		finding.Location = &location
	}
	return finding
}
