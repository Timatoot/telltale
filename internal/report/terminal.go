package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

func analysisStatus(code int) string {
	switch code {
	case 1:
		return "policy_violation"
	case 3:
		return "incomplete"
	default:
		return "pass"
	}
}

func coverageWarnings(c model.Coverage) []string {
	var warnings []string
	for _, s := range c.FilesSkipped {
		warnings = append(warnings, fmt.Sprintf("Skipped %s (%s)", s.Path, s.Reason))
	}
	for _, e := range c.ParseErrors {
		if e.Path == "" {
			warnings = append(warnings, fmt.Sprintf("%s: %s", e.Engine, e.Reason))
			continue
		}
		warnings = append(warnings, fmt.Sprintf("%s %s: %s", e.Engine, e.Path, e.Reason))
	}
	for _, u := range c.UnresolvedRegistrations {
		warnings = append(warnings, fmt.Sprintf("Unresolved registration at %s:%d (%s)", u.Path, u.Line, u.Reason))
	}
	for _, u := range c.UnresolvedDescriptions {
		warnings = append(warnings, fmt.Sprintf("Unresolved description for %s (%s)", u.ToolID, u.Field))
	}
	if c.RuntimeCoverage != nil {
		for _, id := range c.StaticOnlyTools {
			warnings = append(warnings, "Static-only tool: "+id)
		}
		for _, id := range c.RuntimeOnlyTools {
			warnings = append(warnings, "Runtime-only tool: "+id)
		}
		for _, id := range c.AmbiguousJoins {
			warnings = append(warnings, "Ambiguous join: "+id)
		}
	}
	return warnings
}

// RenderTerminal applies color only to the scanner's own status label.
func RenderTerminal(input *model.ScanReport, canary string, noColor bool) ([]byte, error) {
	return RenderTerminalWithSecrets(input, RedactionSecrets{Canary: canary}, noColor)
}

func RenderTerminalWithSecrets(input *model.ScanReport, secrets RedactionSecrets, noColor bool) ([]byte, error) {
	p := presentation{scrub: secrets.redactor(), singleLine: true}
	r, err := p.report(input)
	if err != nil {
		return nil, err
	}
	status := analysisStatus(r.Summary.AnalysisExitCode)
	if !noColor {
		color := "\x1b[32m"
		if r.Summary.AnalysisExitCode != 0 {
			color = "\x1b[33m"
		}
		status = color + status + "\x1b[0m"
	}
	var out bytes.Buffer
	if r.Target.Mode == "probe" {
		fmt.Fprintf(&out, "telltale probe: endpoint=%s mode=%s", r.Target.Endpoint, r.Target.Mode)
	} else {
		fmt.Fprintf(&out, "telltale audit: repo=%s mode=%s", r.Target.RepoName, r.Target.Mode)
	}
	if r.Target.ProtocolEra != "" {
		fmt.Fprintf(&out, " era=%s", r.Target.ProtocolEra)
	}
	fmt.Fprintf(&out, " findings=%d status=%s\n", len(r.Findings), status)
	languages := strings.Join(r.Target.Languages, ", ")
	if languages == "" {
		languages = "none"
	}
	fmt.Fprintln(&out, "Languages:", languages)
	promptCount := r.Coverage.PromptsDiscovered
	if promptCount == 0 {
		promptCount = len(r.Prompts)
	}
	fmt.Fprintf(&out, "Files scanned: %d  Tools discovered: %d  Resources discovered: %d",
		r.Coverage.FilesScanned, r.Coverage.ToolsDiscovered, r.Coverage.ResourcesDiscovered)
	if promptCount > 0 {
		fmt.Fprintf(&out, "  Prompts discovered: %d", promptCount)
	}
	fmt.Fprintf(&out, "  Transports discovered: %d", r.Coverage.TransportsDiscovered)
	if len(r.ServerInstructions) > 0 {
		fmt.Fprintf(&out, "  Server instructions: %d", len(r.ServerInstructions))
	}
	fmt.Fprintf(&out, "  Gating findings: %d  Coverage complete: %t", r.Summary.GatingCount, r.Summary.CoverageComplete)
	if len(r.UnattributedLeads) > 0 {
		fmt.Fprintf(&out, "  Leads: %d", len(r.UnattributedLeads))
	}
	fmt.Fprintln(&out)
	if e := r.EvalSummary; e != nil {
		fmt.Fprintf(&out, "Eval summary: candidates_selected=%d candidates_attempted=%d confirmed_count=%d exhausted_count=%d skipped_count=%d",
			e.CandidatesSelected, e.CandidatesAttempted, e.ConfirmedCount, e.ExhaustedCount, e.SkippedCount)
		if e.TokensUsed != 0 {
			fmt.Fprintf(&out, " tokens_used=%d", e.TokensUsed)
		}
		if len(e.DependencyEdges) > 0 {
			fmt.Fprintf(&out, " dependency_edges=%d", len(e.DependencyEdges))
		}
		fmt.Fprintln(&out)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&out, "\n[%s] %s  %s\n  %s", f.Severity, f.ID, f.Title, f.Surface())
		if loc := f.Location; loc != nil {
			fmt.Fprintf(&out, "  %s:%d:%d", loc.Path, loc.StartLine, loc.StartColumn)
		}
		fmt.Fprintf(&out, "\n  static_status=%s dynamic_status=%s", f.StaticStatus, f.DynamicStatus)
		if f.DynamicReason != nil {
			fmt.Fprintf(&out, " (%s)", *f.DynamicReason)
		}
		if f.Era != "" {
			fmt.Fprintf(&out, " era=%s", f.Era)
		}
		if f.NormativeLevel != "" {
			fmt.Fprintf(&out, " normative_level=%s", f.NormativeLevel)
		}
		if f.Mappings.CheckID != "" {
			fmt.Fprintf(&out, " check_id=%s", f.Mappings.CheckID)
		}
		if len(f.Mappings.OWASP) > 0 {
			fmt.Fprintf(&out, " owasp=%s", strings.Join(f.Mappings.OWASP, ","))
		}
		if len(f.Mappings.SpecRefs) > 0 {
			fmt.Fprintf(&out, " spec_refs=%s", strings.Join(f.Mappings.SpecRefs, ","))
		}
		if f.DeprecationMilestone != "" {
			fmt.Fprintf(&out, " deprecation_milestone=%s", f.DeprecationMilestone)
		}
		fmt.Fprintln(&out)
		fmt.Fprintf(&out, "  %s\n", f.Summary)
		if anomaly := f.BehavioralAnomaly; anomaly != nil {
			fmt.Fprintf(&out, "  behavioral_anomaly=%s source_attribution=%s probes=%d", anomaly.Kind, anomaly.SourceAttribution, anomaly.ProbeCount)
			if anomaly.SamplePayload != "" {
				fmt.Fprintf(&out, " sample_payload=%s", anomaly.SamplePayload)
			}
			fmt.Fprintln(&out)
			if anomaly.Summary != "" {
				fmt.Fprintf(&out, "  %s\n", anomaly.Summary)
			}
		}
		for _, e := range f.Evidence {
			if e.RedactedExcerpt == "" {
				fmt.Fprintf(&out, "  %s: %s\n", e.Source, e.Detail)
				continue
			}
			fmt.Fprintf(&out, "  %s: %s %s\n", e.Source, e.Detail, e.RedactedExcerpt)
		}
	}
	if len(r.UnattributedLeads) > 0 {
		fmt.Fprintln(&out, "\nUnattributed leads (partial coverage, non-gating):")
		for _, l := range r.UnattributedLeads {
			fmt.Fprintf(&out, "  [%s] %s:%d:%d %s", l.RuleID, l.Span.Path, l.Span.StartLine, l.Span.StartColumn, l.NormalizedCallee)
			if l.TaintedParameter != "" {
				fmt.Fprintf(&out, " (param=%s)", l.TaintedParameter)
			}
			fmt.Fprintln(&out)
		}
	}
	for _, warning := range coverageWarnings(r.Coverage) {
		fmt.Fprintln(&out, "Coverage:", warning)
	}
	for _, h := range r.Coverage.AnalysisLimits.CrossFileHelperCalls {
		fmt.Fprintf(&out, "analysis_limits: %s calls into %s\n", h.ToolID, h.CalleeModule)
	}
	for _, w := range r.Coverage.AnalysisLimits.EngineWarnings {
		if w.RuleID == "" {
			fmt.Fprintf(&out, "analysis_limits: %s: %s\n", w.Engine, w.Detail)
			continue
		}
		fmt.Fprintf(&out, "analysis_limits: %s (%s): %s\n", w.Engine, w.RuleID, w.Detail)
	}
	return guardedOutput(out.Bytes(), secrets, nil)
}
