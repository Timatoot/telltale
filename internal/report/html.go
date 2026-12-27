package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"regexp"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

//go:embed templates/report.html.tmpl
var htmlSource string

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{
	"warnings":       coverageWarnings,
	"status":         analysisStatus,
	"formatEvidence": formatEvidence,
}).Parse(htmlSource))

// Verifiers put single-token oracle fields around an unquoted payload.
// Each pattern is anchored and matches structured trailing fields so payload,
// path, and argv text can contain spaces and strings that look like fields.
var (
	observedTelemetry = regexp.MustCompile(`^(?:boundary_claim=(?P<boundary_claim>[^ ]+) |guard_reason=(?P<guard_reason>[^ ]+) )?payload=(?P<payload>.*) (?:` +
		`variant=(?P<variant>[^ ]+) content_path=(?P<content_path>[^ ]+(?: \(concatenated\))?)|` +
		`marker=(?P<marker>[^ ]+) workspace_diff=(?P<workspace_diff>[^ ]+)|` +
		`mut_diff=(?P<mut_diff>[^ ]+))$`)
	observedEnvTelemetry = regexp.MustCompile(`^env_key=(?P<env_key>[^ ]+) variant=(?P<variant>[^ ]+) ` +
		`content_path=(?P<content_path>[^ ]+(?: \(concatenated\))?)$`)
	observedSeccompPath = regexp.MustCompile(`^(?:boundary_claim=(?P<boundary_claim>[^ ]+) |guard_reason=(?P<guard_reason>[^ ]+) )?` +
		`payload=(?P<payload>.*) syscall=(?P<syscall>[^ ]+) path=(?P<path>.*)$`)
	observedSeccompExec = regexp.MustCompile(`^syscall=(?P<syscall>[^ ]+) path=(?P<path>.*) ` +
		`argv=(?P<argv>.*) payload=(?P<payload>.*)$`)
	observedSeccompEndpoint = regexp.MustCompile(`^payload=(?P<payload>.*) syscall=(?P<syscall>[^ ]+) ` +
		`dest=(?P<dest>[^ ]+)(?: graft=(?P<graft>[^ ]+))?$`)
	observedSeccompOpenWorld = regexp.MustCompile(`^syscall=(?P<syscall>[^ ]+) dest=(?P<dest>[^ ]+)$`)
	observedInotify          = regexp.MustCompile(`^(?:boundary_claim=(?P<boundary_claim>[^ ]+) |guard_reason=(?P<guard_reason>[^ ]+) )?` +
		`payload=(?P<payload>.*) event=(?P<event>[^ ]+) mount=(?P<mount>[^ ]+) name=(?P<name>.*)$`)
	observedWeakInotify = regexp.MustCompile(`^guard_reason=(?P<guard_reason>[^ ]+) payload=(?P<payload>.*) ` +
		`mount=(?P<mount>[^ ]+) name=(?P<name>[^ ]+) event=(?P<event>[^ ]+)$`)
)

type evidenceField struct{ Label, Value string }

type formattedEvidence struct {
	Payload  string
	Metadata []evidenceField
}

// formatEvidence receives an already sanitized EvidenceItem. Its strings
// remain subject to html/template escaping in both code and text nodes.
func formatEvidence(e model.EvidenceItem) *formattedEvidence {
	if e.Kind != model.EvidenceObserved {
		return nil
	}
	detail := e.Detail
	retryApplied := false
	if trimmed, ok := strings.CutSuffix(detail, " error_feedback_retry=applied"); ok {
		detail = trimmed
		retryApplied = true
	}
	var patterns []*regexp.Regexp
	switch e.Source {
	case model.SourceMCPStdio:
		patterns = []*regexp.Regexp{observedTelemetry, observedEnvTelemetry}
	case model.SourceSandboxFS:
		patterns = []*regexp.Regexp{observedTelemetry}
	case model.SourceSeccomp, model.SourceSeccompGraft:
		patterns = []*regexp.Regexp{observedSeccompExec, observedSeccompPath, observedSeccompEndpoint, observedSeccompOpenWorld}
	case model.SourceSandboxInotify:
		patterns = []*regexp.Regexp{observedInotify, observedWeakInotify}
	default:
		return nil
	}
	for _, pattern := range patterns {
		fields := pattern.FindStringSubmatch(detail)
		if fields == nil {
			continue
		}
		evidence := formattedEvidence{}
		for i, name := range pattern.SubexpNames() {
			if name == "" || fields[i] == "" {
				continue
			}
			if name == "payload" {
				evidence.Payload = fields[i]
				continue
			}
			evidence.Metadata = append(evidence.Metadata, evidenceField{strings.ReplaceAll(name, "_", " "), fields[i]})
		}
		if retryApplied {
			evidence.Metadata = append(evidence.Metadata, evidenceField{"error feedback retry", "applied"})
		}
		return &evidence
	}
	return nil
}

func RenderHTML(input *model.ScanReport, canary string) ([]byte, error) {
	return RenderHTMLWithSecrets(input, RedactionSecrets{Canary: canary})
}

func RenderHTMLWithSecrets(input *model.ScanReport, secrets RedactionSecrets) ([]byte, error) {
	p := presentation{scrub: secrets.redactor(), singleLine: true}
	r, err := p.report(input)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := htmlReport.Execute(&out, r); err != nil {
		return nil, fmt.Errorf("render HTML: %w", err)
	}
	return guardedOutput(out.Bytes(), secrets, func(value string) string {
		// Text nodes rendered by html/template also escape plus signs.
		return strings.ReplaceAll(template.HTMLEscapeString(value), "+", "&#43;")
	})
}
