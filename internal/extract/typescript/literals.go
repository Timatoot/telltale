package typescript

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// Only cook literal source text. Substitutions have their own CST nodes,
// including when their expression happens to contain a literal.
func (f *sourceFile) literal(n *sitter.Node) *string {
	n = unwrapExpr(n)
	switch kind(n) {
	case "template_string":
		for child := range children(n) {
			if child.Kind() == "template_substitution" {
				return nil
			}
		}
	case "string":
	default:
		return nil
	}
	s := f.text(n)
	if len(s) < 2 {
		return nil
	}
	return cookLiteral(s[1 : len(s)-1])
}

// cookLiteral decodes the raw body of a string or template-literal chunk.
// Invalid or legacy escapes fail closed.
func cookLiteral(raw string) *string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var out strings.Builder
	for {
		before, rest, escaped := strings.Cut(s, "\\")
		out.WriteString(before)
		if !escaped {
			value := out.String()
			return &value
		}
		if len(rest) == 0 {
			return nil
		}
		ch := rest[0]
		s = rest[1:]
		switch ch {
		case '\n':
		case 'b', 'f', 'n', 'r', 't', 'v':
			out.WriteByte("\b\f\n\r\t\v"[strings.IndexByte("bfnrtv", ch)])
		case '0':
			if len(s) > 0 && s[0] >= '0' && s[0] <= '9' {
				return nil
			}
			out.WriteByte(0)
		case '1', '2', '3', '4', '5', '6', '7', '8', '9':
			return nil // Legacy octal and non-octal decimal escapes.
		case 'x', 'u':
			r, tail, ok := hexEscape(ch, s)
			if !ok {
				return nil
			}
			if utf16.IsSurrogate(r) {
				if !strings.HasPrefix(tail, "\\u") {
					return nil
				}
				low, next, valid := hexEscape('u', tail[2:])
				r = utf16.DecodeRune(r, low)
				if !valid || r == utf8.RuneError {
					return nil
				}
				tail = next
			}
			out.WriteRune(r)
			s = tail
		default:
			r, width := utf8.DecodeRuneInString(rest)
			if r != '\u2028' && r != '\u2029' {
				out.WriteRune(r)
			}
			s = rest[width:]
		}
	}
}

// templateParts walks a template string's literal chunks and substitution
// expressions in source order. A callback returning false, an invalid escape,
// or an unexpected child shape fails closed.
func (f *sourceFile) templateParts(n *sitter.Node, onLiteral func(string) bool, onSubstitution func(*sitter.Node) bool) bool {
	var raw strings.Builder
	flush := func() bool {
		if raw.Len() == 0 {
			return true
		}
		cooked := cookLiteral(raw.String())
		raw.Reset()
		return cooked != nil && onLiteral(*cooked)
	}
	for child := range children(n) {
		switch child.Kind() {
		case "template_substitution":
			if !flush() {
				return false
			}
			expr := first(child)
			if expr == nil || !onSubstitution(expr) {
				return false
			}
		case "string_fragment", "escape_sequence":
			raw.WriteString(f.text(child))
		default:
			return false
		}
	}
	return flush()
}

// joinConstStrings concatenates constant-folded string chunks while enforcing
// the folding byte cap.
func joinConstStrings(parts ...string) (string, bool) {
	total := 0
	for _, part := range parts {
		if len(part) > maxConstStringBytes-total {
			return "", false
		}
		total += len(part)
	}
	return strings.Join(parts, ""), true
}

func hexEscape(ch byte, s string) (rune, string, bool) {
	width := 4
	if ch == 'x' {
		width = 2
	} else if strings.HasPrefix(s, "{") {
		digits, tail, ok := strings.Cut(s[1:], "}")
		v, err := strconv.ParseUint(digits, 16, 32)
		if !ok || err != nil || v > utf8.MaxRune {
			return 0, "", false
		}
		return rune(v), tail, true
	}
	if len(s) < width {
		return 0, "", false
	}
	v, err := strconv.ParseUint(s[:width], 16, 16)
	return rune(v), s[width:], err == nil
}
