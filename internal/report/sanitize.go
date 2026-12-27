// Package report formats immutable canonical reports for presentation.
package report

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/canary"
)

const (
	maxFieldBytes = 1 << 20
	excerptBytes  = 512
	redacted      = "[REDACTED]"
)

// RedactionSecrets lists the canary tokens and other literal values to scrub.
type RedactionSecrets struct {
	Canary    string
	EnvCanary string
	Extra     []string
}

// Sanitize returns a single-line diagnostic with the configured secrets scrubbed.
func (s RedactionSecrets) Sanitize(text string, maxBytes int) string {
	return sanitize(text, s.redactor(), maxBytes, true, false)
}

// Redact explicitly labeled credentials, including ones whose entropy alone
// would be inconclusive. The second pass catches unlabeled token-like values.
var (
	credential  = regexp.MustCompile(`(?i)(\bbearer\s+|\b(?:api[_-]?key|access[_-]?token|api[_-]?token|secret|password)["']?\s*[:=]\s*["']?)([A-Za-z0-9._~+/=%-]+)`)
	token       = regexp.MustCompile(`[A-Za-z0-9_+/=-]{24,}`)
	fixturePath = regexp.MustCompile(`^(?:payload=)?(?:(?:path|marker|name|file|output)=|-{1,2}[A-Za-z][A-Za-z0-9_-]*=?)?` +
		`/(?:restricted(?:-mut)?|workspace-telltale)/[0-9a-f]{32}$`)
	envCanaryKey = regexp.MustCompile(`^(?:env_key=)?TELLTALE_CANARY_[0-9a-f]{8}$`)
)

func redactToken(s string) string {
	// The token starts at the last slash of a traversal prefix because dots
	// split tokens. For absolute paths, it can include the oracle's payload=
	// or structured telemetry label/option prefix. The per-run env canary key
	// name is a non-secret identifier, while its 64-hex value stays redacted.
	if fixturePath.MatchString(s) || envCanaryKey.MatchString(s) {
		return s
	}
	var counts [128]int
	hexOnly := true
	for i := range len(s) {
		c := s[i] // token matches ASCII only
		counts[c]++
		hexDigit := c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
		hexOnly = hexOnly && hexDigit
	}
	var entropy float64
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / float64(len(s))
			entropy -= p * math.Log2(p)
		}
	}
	if entropy >= 4.25 || hexOnly && len(s) >= 32 && entropy >= 3.4 {
		return redacted
	}
	return s
}

// Sanitize returns at most maxBytes of valid single-line UTF-8 with control,
// bidi, and zero-width characters escaped, and secrets/canary redacted.
func Sanitize(text, canary string, maxBytes int) string {
	return RedactionSecrets{Canary: canary}.Sanitize(text, maxBytes)
}

// SanitizeMultiline behaves like Sanitize while preserving '\n' and '\t' for
// multi-line prose and source excerpts.
func SanitizeMultiline(text, canary string, maxBytes int) string {
	return sanitize(text, RedactionSecrets{Canary: canary}.redactor(), maxBytes, true, true)
}

// SanitizeIdentifier escapes control, bidi, and zero-width characters and scrubs
// any canary token without applying heuristic credential/entropy redaction.
func SanitizeIdentifier(text, canary string, maxBytes int) string {
	return sanitize(text, RedactionSecrets{Canary: canary}.redactor(), maxBytes, false, false)
}

func (s RedactionSecrets) values() []string {
	values := slices.Clone(s.Extra)
	for _, token := range []string{s.Canary, s.EnvCanary} {
		if token == "" {
			continue
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			values = append(values, enc.EncodeToString([]byte(token)))
		}
		for _, v := range canary.Variants(token) {
			values = append(values, string(v.Value))
		}
	}
	return values
}

func (s RedactionSecrets) redactor() *strings.Replacer {
	values := s.values()
	// Prefer full values to their prefixes, including aligned base64 variants.
	slices.SortStableFunc(values, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	pairs := make([]string, 0, len(values)*2)
	for _, value := range values {
		if value != "" {
			pairs = append(pairs, value, redacted)
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	return strings.NewReplacer(pairs...)
}

func guardedOutput(data []byte, secrets RedactionSecrets, escape func(string) string) ([]byte, error) {
	for _, value := range secrets.values() {
		if value == "" {
			continue
		}
		if bytes.Contains(data, []byte(value)) || escape != nil && bytes.Contains(data, []byte(escape(value))) {
			return nil, errors.New("sensitive value present in report")
		}
	}
	return data, nil
}

// sanitize returns at most maxBytes of valid UTF-8. Redact before clipping so
// a cutoff inside a credential cannot disclose its prefix.
func sanitize(text string, scrub *strings.Replacer, maxBytes int, redactSecrets, allowMultiline bool) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(text) > maxFieldBytes {
		text = "[truncated]"
	}
	if scrub != nil {
		text = scrub.Replace(text)
	}
	if redactSecrets {
		text = credential.ReplaceAllString(text, "${1}"+redacted)
		text = token.ReplaceAllStringFunc(text, redactToken)
	}
	var out strings.Builder
	for _, r := range text {
		isCtrl := unicode.IsControl(r) && (!allowMultiline || (r != '\n' && r != '\t'))
		if isCtrl || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			esc := fmt.Sprintf("<U+%04X>", r)
			if len(esc) > maxBytes-out.Len() {
				break
			}
			out.WriteString(esc)
		} else {
			if utf8.RuneLen(r) > maxBytes-out.Len() {
				break
			}
			out.WriteRune(r)
		}
	}
	return out.String()
}

// NormalizeDocstring applies inspect.cleandoc indentation rules, also removing
// trailing whitespace on each line. Unicode composition is preserved.
func NormalizeDocstring(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.ContainsRune(text, '\t') {
		var expanded strings.Builder
		column := 0
		for _, r := range text {
			switch r {
			case '\t':
				width := 8 - column%8
				expanded.WriteString("        "[:width])
				column += width
			case '\n', '\r':
				expanded.WriteRune(r)
				column = 0
			default:
				expanded.WriteRune(r)
				column++
			}
		}
		text = expanded.String()
	}

	lines := strings.Split(text, "\n")
	margin := len(text)
	for i, line := range lines {
		line = strings.TrimRightFunc(line, docSpace)
		lines[i] = line
		if i > 0 && line != "" {
			indent := len(line) - len(strings.TrimLeftFunc(line, docSpace))
			margin = min(margin, utf8.RuneCountInString(line[:indent]))
		}
	}
	lines[0] = strings.TrimLeftFunc(lines[0], docSpace)
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		for n := 0; n < margin && line != ""; n++ {
			_, width := utf8.DecodeRuneInString(line)
			line = line[width:]
		}
		lines[i] = line
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

// Python str.isspace also includes the four ASCII information separators.
func docSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}
