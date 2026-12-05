package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

//go:embed templates/report.html.tmpl
var htmlSource string

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{
	"warnings": coverageWarnings,
	"status":   analysisStatus,
}).Parse(htmlSource))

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
