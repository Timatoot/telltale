package report

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/canary"
	"github.com/Timatoot/telltale/internal/model"
)

func TestEncodedCanaryAcrossReports(t *testing.T) {
	// Include characters whose standard vs URL-safe base64 encodings diverge (+,/ vs -,_).
	token := "?>?>?>?>0123456789abcdef?>?>?>?>0123456789abcdef?>?>?>?>01234567"
	encodedHex := hex.EncodeToString([]byte(token))
	stdB64 := base64.StdEncoding.EncodeToString([]byte(token))
	urlB64 := base64.RawURLEncoding.EncodeToString([]byte(token))
	if !strings.ContainsAny(stdB64, "+/") || !strings.ContainsAny(urlB64, "-_") {
		t.Fatalf("test token must produce distinct std (%q) and url (%q) base64", stdB64, urlB64)
	}
	for _, value := range []string{
		token, encodedHex, strings.ToUpper(encodedHex),
		stdB64, urlB64,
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

	// Verify fail-closed output guard catches leaked encoded token on ALL 4 renderers.
	r, snapshot := reporterFixture()
	r.Findings[0].ID = encodedHex // Trusted field outside presentation redaction.
	for name, render := range map[string]func() ([]byte, error){
		"json":     func() ([]byte, error) { return RenderJSON(&r, token) },
		"terminal": func() ([]byte, error) { return RenderTerminal(&r, token, true) },
		"sarif":    func() ([]byte, error) { return RenderSARIF(&r, token, snapshot) },
		"html":     func() ([]byte, error) { return RenderHTML(&r, token) },
	} {
		if data, err := render(); err == nil || data != nil {
			t.Fatalf("%s final output guard accepted encoded token", name)
		}
	}
}

func TestEnvCanaryRedactionAcrossReports(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var values []string
	values = append(values, token)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		values = append(values, enc.EncodeToString([]byte(token)))
	}
	for _, variant := range canary.Variants(token) {
		values = append(values, string(variant.Value))
	}

	secrets := RedactionSecrets{EnvCanary: token}
	available := secrets.values()
	for _, value := range values {
		found := false
		for _, candidate := range available {
			if candidate == value {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("RedactionSecrets.values() missing EnvCanary variant %q", value)
		}
	}

	for _, value := range values {
		r, snapshot := reporterFixture()
		r.Coverage.RuntimeCoverage = &model.RuntimeCoverage{RuntimeOnlyTools: []string{value}}
		r.Findings[0].Evidence[0].RedactedExcerpt = value
		for name, render := range map[string]func() ([]byte, error){
			"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
			"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
			"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
			"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
		} {
			out, err := render()
			if err != nil || bytes.Contains(out, []byte(value)) || !bytes.Contains(out, []byte(redacted)) {
				t.Fatalf("%s EnvCanary redaction failed for %q: %v", name, value, err)
			}
		}
	}

	// Fail closed if the env canary reaches a trusted field outside presentation redaction.
	for _, value := range []string{token, base64.StdEncoding.EncodeToString([]byte(token)), hex.EncodeToString([]byte(token))} {
		r, snapshot := reporterFixture()
		r.Findings[0].ID = value
		for name, render := range map[string]func() ([]byte, error){
			"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
			"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
			"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
			"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
		} {
			if data, err := render(); err == nil || data != nil {
				t.Fatalf("%s final output guard accepted leaked EnvCanary %q", name, value)
			}
		}
	}
}
