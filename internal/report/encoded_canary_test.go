package report

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestEncodedCanaryAcrossReports(t *testing.T) {
	token := strings.Repeat("0123456789abcdef", 4)
	encodedHex := hex.EncodeToString([]byte(token))
	for _, value := range []string{
		token, encodedHex, strings.ToUpper(encodedHex),
		base64.StdEncoding.EncodeToString([]byte(token)),
		base64.RawURLEncoding.EncodeToString([]byte(token)),
		base64.StdEncoding.EncodeToString([]byte("x" + token + "suffix")),
		base64.StdEncoding.EncodeToString([]byte("xy" + token + "suffix")),
	} {
		r, snapshot := reporterFixture()
		r.Inventory[0].ToolID, r.Inventory[0].Name = "live:"+value, value
		r.Coverage.RuntimeCoverage = &model.RuntimeCoverage{RuntimeOnlyTools: []string{value}}
		r.Findings[0].ToolID = "live:" + value
		const extra = "synthetic startup credential"
		r.Findings[0].Evidence[0].RedactedExcerpt = value + " " + extra
		secrets := RedactionSecrets{Canary: token, Extra: []string{extra}}
		for name, render := range map[string]func() ([]byte, error){
			"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
			"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
			"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
			"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
		} {
			out, err := render()
			if err != nil || bytes.Contains(out, []byte(value)) || bytes.Contains(out, []byte(extra)) || !bytes.Contains(out, []byte(redacted)) {
				t.Fatalf("%s redaction failed: %v", name, err)
			}
		}
	}
	r, _ := reporterFixture()
	r.Findings[0].ID = encodedHex // Trusted field outside presentation redaction.
	if data, err := RenderJSON(&r, token); err == nil || data != nil {
		t.Fatal("final output guard accepted encoded token")
	}
}
