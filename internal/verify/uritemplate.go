package verify

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/mcpclient"
)

const (
	maxURITemplateBytes = 8 << 10
	maxURIExpressions   = 32
	maxResourceURIBytes = 2 << 20
)

var resourceVariable = regexp.MustCompile(`^(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})+(?:\.(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})+)*$`)
var resourceScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:(?://)?`)

// SynthesizeResourceURI expands single-variable simple and reserved expressions.
// Other variables receive "telltale". For a low-level uri parameter absent from
// the template, the routing scheme (including // when present) prefixes the
// reserved-expanded payload. The entire template is validated before fallback.
// Callers must screen the result against their canary token before sending it.
func SynthesizeResourceURI(template, taintedParam, payload string) (string, error) {
	if len(template) == 0 || len(template) > maxURITemplateBytes ||
		len(payload) > maxResourceURIBytes || len(taintedParam) > maxURITemplateBytes ||
		!resourceVariable.MatchString(taintedParam) || !utf8.ValidString(template) || !utf8.ValidString(payload) {
		return "", ErrUnsupportedSchema
	}
	var out strings.Builder
	found, expressions := false, 0
	for rest := template; rest != ""; {
		i := strings.IndexAny(rest, "{}")
		if i == -1 {
			i = len(rest)
		}
		literal := rest[:i]
		if !validURILiteral(literal) || !appendURIValue(&out, literal, true) {
			return "", ErrUnsupportedSchema
		}
		rest = rest[i:]
		if rest == "" {
			break
		}
		if rest[0] != '{' {
			return "", ErrUnsupportedSchema
		}
		expr, tail, closed := strings.Cut(rest[1:], "}")
		expressions++
		if !closed || expressions > maxURIExpressions {
			return "", ErrUnsupportedSchema
		}
		name, reserved := strings.CutPrefix(expr, "+")
		if !resourceVariable.MatchString(name) {
			return "", ErrUnsupportedSchema
		}
		value := "telltale"
		if name == taintedParam {
			value, found = payload, true
		}
		if !appendURIValue(&out, value, reserved) {
			return "", ErrUnsupportedSchema
		}
		rest = tail
	}
	if found {
		return out.String(), nil
	}
	if taintedParam != "uri" {
		return "", ErrUnsupportedSchema
	}
	prefix := resourceScheme.FindString(template)
	if prefix == "" {
		return "", ErrUnsupportedSchema
	}
	out.Reset()
	out.WriteString(prefix)
	if !appendURIValue(&out, payload, true) {
		return "", ErrUnsupportedSchema
	}
	return out.String(), nil
}

func uriUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", rune(c))
}

func uriPercentTriplet(s string, i int) bool {
	return i+2 < len(s) && s[i] == '%' && strings.ContainsRune("0123456789abcdefABCDEF", rune(s[i+1])) &&
		strings.ContainsRune("0123456789abcdefABCDEF", rune(s[i+2]))
}

// RFC 6570 literals exclude whitespace, controls and delimiters used by the
// template grammar. Non-ASCII literals are encoded as UTF-8 octets on output.
func validURILiteral(s string) bool {
	for i, r := range s {
		if r <= 0x20 || r >= 0x7f && r < 0xa0 || r >= 0xfdd0 && r <= 0xfdef || r&0xffff >= 0xfffe || strings.ContainsRune("\"'<>\\^`{|}", r) ||
			r == '%' && !uriPercentTriplet(s, i) {
			return false
		}
	}
	return true
}

// Append incrementally so repeated expressions cannot allocate beyond the
// shared output budget. Reserved expansion preserves existing percent triplets.
func appendURIValue(out *strings.Builder, value string, reserved bool) bool {
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case reserved && uriPercentTriplet(value, i):
			if out.Len() > maxResourceURIBytes-3 {
				return false
			}
			out.WriteString(value[i : i+3])
			i += 2
		case uriUnreserved(c) || reserved && strings.ContainsRune(":/?#[]@!$&'()*+,;=", rune(c)):
			if out.Len() == maxResourceURIBytes {
				return false
			}
			out.WriteByte(c)
		default:
			if out.Len() > maxResourceURIBytes-3 {
				return false
			}
			out.WriteByte('%')
			out.WriteByte(hex[c>>4])
			out.WriteByte(hex[c&15])
		}
	}
	return true
}

// matchLiveResource joins a static URI template to an exact advertised URI or
// template. Found indicates at least one match. Ambiguous matches leave the
// returned template empty.
func matchLiveResource(staticURI string, resources []mcpclient.LiveResource, templates []mcpclient.LiveResourceTemplate) (liveTemplate string, found bool, ambiguous bool) {
	if staticURI == "" {
		return "", false, false
	}
	for _, resource := range resources {
		if resource.URI == staticURI {
			if found {
				return "", true, true
			}
			found = true
		}
	}
	for _, template := range templates {
		if template.URITemplate == staticURI {
			if found {
				return "", true, true
			}
			found = true
		}
	}
	if found {
		return staticURI, true, false
	}
	return "", false, false
}
