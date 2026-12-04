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
	s = strings.ReplaceAll(s[1:len(s)-1], "\r\n", "\n")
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
