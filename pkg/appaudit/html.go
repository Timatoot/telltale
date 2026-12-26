package appaudit

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/Timatoot/telltale/pkg/linttypes"
	"golang.org/x/net/html"
)

const (
	maxHTMLBytes    = 512 << 10
	maxExcerptBytes = 160
	maxHTMLFindings = 256
)

// scriptSinkPatterns are the deterministic inline-script DOM XSS sink and
// wildcard postMessage signatures defined by SEP-1865 / PLAN_P1 EXT-05.
var scriptSinkPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{name: "innerHTML", re: regexp.MustCompile(`(?i)\binnerHTML\b`)},
	{name: "outerHTML", re: regexp.MustCompile(`(?i)\bouterHTML\b`)},
	{name: "insertAdjacentHTML", re: regexp.MustCompile(`(?i)\binsertAdjacentHTML\b`)},
	{name: "document.write", re: regexp.MustCompile(`(?i)\bdocument\s*\.\s*write\s*\(`)},
	{name: "document.writeln", re: regexp.MustCompile(`(?i)\bdocument\s*\.\s*writeln\s*\(`)},
	{name: "eval", re: regexp.MustCompile(`(?i)\beval\s*\(`)},
	{name: "new Function", re: regexp.MustCompile(`(?i)\bnew\s+Function\s*\(`)},
	{name: "setTimeout", re: regexp.MustCompile(`(?i)\bsetTimeout\s*\(\s*['"]`)},
	{name: "setInterval", re: regexp.MustCompile(`(?i)\bsetInterval\s*\(\s*['"]`)},
}

var postMessageCall = regexp.MustCompile(`(?i)\bpostMessage\s*\(`)

var javascriptURLAttrs = map[string]bool{
	"href":       true,
	"src":        true,
	"action":     true,
	"formaction": true,
}

// htmlAuditResult carries DOM XSS findings and bounded sink evidence for the
// paired unsafe-inline CSP check.
type htmlAuditResult struct {
	findings []linttypes.Finding
	sink     bool
	excerpt  string
}

// lintHTML tokenizes untrusted HTML with x/net/html and detects inline event
// handler attributes, javascript: URLs, inline script DOM XSS sinks, and
// wildcard postMessage target origins. Input is bounded to 512 KiB.
func lintHTML(surface string, htmlBody []byte) htmlAuditResult {
	if len(htmlBody) == 0 {
		return htmlAuditResult{}
	}
	if len(htmlBody) > maxHTMLBytes {
		htmlBody = htmlBody[:maxHTMLBytes]
	}
	z := html.NewTokenizer(bytes.NewReader(htmlBody))
	line := 1
	inScript := false
	var result htmlAuditResult
	seen := make(map[string]bool)

	addFinding := func(fieldPath, detail, excerpt string, matchLine int) {
		if len(result.findings) >= maxHTMLFindings {
			return
		}
		excerpt = excerptText(excerpt, maxExcerptBytes)
		key := fieldPath + "\x00" + detail + "\x00" + excerpt
		if seen[key] {
			return
		}
		seen[key] = true
		result.sink = true
		if result.excerpt == "" {
			result.excerpt = excerpt
		}
		result.findings = append(result.findings, linttypes.Finding{
			RuleID:         RuleDOMXSSOrPostMessage,
			CheckID:        checkAppUI,
			Severity:       linttypes.SeverityHigh,
			Deterministic:  true,
			Title:          "DOM XSS sink or wildcard postMessage in MCP App HTML",
			Summary:        "An MCP App HTML resource contains an inline event handler, javascript: URL, dangerous DOM XSS sink in inline script, or wildcard postMessage target origin that can execute injected script in the app iframe.",
			Remediation:    "Remove inline event handlers and javascript: URLs, avoid innerHTML/outerHTML/document.write/eval/string timer sinks, and pass an explicit target origin to postMessage instead of \"*\".",
			Surface:        surface,
			FieldPath:      fieldPath,
			Line:           matchLine,
			Detail:         detail,
			Excerpt:        excerpt,
			CWE:            []string{"CWE-79", "CWE-345"},
			OWASP:          []string{"MCP05"},
			SpecRefs:       []string{"SEP-1865"},
			NormativeLevel: "MUST",
		})
	}

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		raw := z.Raw()
		tokenLine := line
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			tag := strings.ToLower(token.Data)
			for _, attr := range token.Attr {
				key := strings.ToLower(attr.Key)
				if len(key) > 2 && strings.HasPrefix(key, "on") {
					addFinding(
						tag+"["+key+"]",
						"inline event-handler attribute on <"+tag+">",
						key+"="+attr.Val,
						tokenLine,
					)
				}
				if javascriptURLAttrs[key] && isJavascriptURL(attr.Val) {
					addFinding(
						tag+"["+key+"]",
						"javascript: URL in <"+tag+"> "+key+" attribute",
						attr.Val,
						tokenLine,
					)
				}
			}
			if tag == "script" && tt == html.StartTagToken {
				inScript = true
			}
		case html.EndTagToken:
			token := z.Token()
			if strings.EqualFold(token.Data, "script") {
				inScript = false
			}
		case html.TextToken:
			if inScript {
				text := string(z.Text())
				scanScriptText(text, tokenLine, addFinding)
			}
		}
		line += bytes.Count(raw, []byte{'\n'})
		if len(result.findings) >= maxHTMLFindings {
			break
		}
	}
	return result
}

type scriptMatch struct {
	name  string
	start int
	end   int
}

func scanScriptText(text string, startLine int, add func(fieldPath, detail, excerpt string, matchLine int)) {
	if text == "" {
		return
	}
	var matches []scriptMatch
	for _, pattern := range scriptSinkPatterns {
		locations := pattern.re.FindAllStringIndex(text, 32)
		for _, loc := range locations {
			matches = append(matches, scriptMatch{name: pattern.name, start: loc[0], end: loc[1]})
		}
	}
	matches = append(matches, findWildcardPostMessages(text)...)
	if len(matches) == 0 {
		return
	}
	// Deterministic order by source offset, then sink name.
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0; j-- {
			a, b := matches[j-1], matches[j]
			if a.start < b.start || (a.start == b.start && a.name <= b.name) {
				break
			}
			matches[j-1], matches[j] = b, a
		}
	}
	for _, match := range matches {
		matchLine := startLine + strings.Count(text[:match.start], "\n")
		excerpt := contextExcerpt(text, match.start, match.end)
		fieldPath := fmt.Sprintf("script[%s]@L%d", match.name, matchLine)
		detail := "DOM XSS sink in inline script: " + match.name
		if match.name == "postMessage" {
			detail = "wildcard postMessage target origin in inline script"
		}
		add(fieldPath, detail, excerpt, matchLine)
	}
}

// findWildcardPostMessages detects postMessage calls whose targetOrigin
// (second argument, with or without a third transfer argument) is a literal
// "*", including nested calls in the message argument.
func findWildcardPostMessages(text string) []scriptMatch {
	var matches []scriptMatch
	calls := postMessageCall.FindAllStringIndex(text, 32)
	for _, loc := range calls {
		openParen := loc[1] - 1
		closeParen := matchingParen(text, openParen)
		if closeParen < 0 {
			continue
		}
		args := splitTopLevelArgs(text[openParen+1 : closeParen])
		if len(args) < 2 {
			continue
		}
		target := strings.TrimSpace(args[1])
		if target == `'*'` || target == `"*"` {
			matches = append(matches, scriptMatch{name: "postMessage", start: loc[0], end: closeParen + 1})
		}
	}
	return matches
}

func matchingParen(text string, open int) int {
	if open < 0 || open >= len(text) || text[open] != '(' {
		return -1
	}
	depth := 0
	var quote byte
	for i := open; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(text) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTopLevelArgs(args string) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(args) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, args[start:])
	return parts
}

func contextExcerpt(text string, start, end int) string {
	const radius = 24
	if start > radius {
		start -= radius
	} else {
		start = 0
	}
	if end+radius < len(text) {
		end += radius
	} else {
		end = len(text)
	}
	return text[start:end]
}

func isJavascriptURL(raw string) bool {
	var normalized strings.Builder
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			continue
		}
		normalized.WriteRune(r)
	}
	return strings.HasPrefix(strings.ToLower(normalized.String()), "javascript:")
}

func isInvisibleFormatRune(r rune) bool {
	switch {
	case r == 0x00AD || r == 0xFEFF:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x206F:
		return true
	case r >= 0xFFF9 && r <= 0xFFFB:
		return true
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	default:
		return false
	}
}

// excerptText bounds and sanitizes untrusted excerpt text without retaining
// raw control or invisible/BiDi characters.
func excerptText(value string, limit int) string {
	if limit <= 0 || value == "" {
		return ""
	}
	var out strings.Builder
	lastSpace := false
	for _, r := range value {
		var token string
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			if !lastSpace {
				out.WriteByte(' ')
				lastSpace = true
			}
			continue
		case r < 0x20 || r == 0x7f || isInvisibleFormatRune(r):
			token = fmt.Sprintf("<U+%04X>", r)
		default:
			token = string(r)
		}
		if out.Len()+len(token) > limit {
			break
		}
		out.WriteString(token)
		lastSpace = false
	}
	return strings.TrimSpace(out.String())
}
