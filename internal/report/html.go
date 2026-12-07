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
// Match the trailing fields from the end so payload text can contain spaces
// and even strings that look like oracle fields.
var observedTelemetry = regexp.MustCompile(`^(?:boundary_claim=(?P<boundary_claim>[^ ]+) )?payload=(.*) (?:` +
	`variant=(?P<variant>[^ ]+) content_path=(?P<content_path>[^ ]+(?: \(concatenated\))?)|` +
	`marker=(?P<marker>[^ ]+) workspace_diff=(?P<workspace_diff>[^ ]+)|` +
	`mut_diff=(?P<mut_diff>[^ ]+))$`)

type evidenceField struct{ Label, Value string }

type formattedEvidence struct {
	Payload  string
	Metadata []evidenceField
}

// formatEvidence receives an already sanitized EvidenceItem. Its strings
// remain subject to html/template escaping in both code and text nodes.
func formatEvidence(e model.EvidenceItem) *formattedEvidence {
	if e.Kind != model.EvidenceObserved || (e.Source != model.SourceMCPStdio && e.Source != model.SourceSandboxFS) {
		return nil
	}
	fields := observedTelemetry.FindStringSubmatch(e.Detail)
	if fields == nil {
		return nil
	}
	// The payload is the only unnamed capture.
	evidence := formattedEvidence{Payload: fields[2]}
	for i, name := range observedTelemetry.SubexpNames() {
		if name != "" && fields[i] != "" {
			evidence.Metadata = append(evidence.Metadata, evidenceField{strings.ReplaceAll(name, "_", " "), fields[i]})
		}
	}
	return &evidence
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
