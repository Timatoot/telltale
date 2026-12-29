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

// scriptSinkPatterns are the deterministic inline-script DOM XSS sink
// signatures evaluated for EXT-05.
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
	{name: "srcdoc", re: regexp.MustCompile(`(?i)(?:\.\s*srcdoc\s*=|setAttribute\s*\(\s*['"]srcdoc['"])`)},
}

var (
	postMessageCall      = regexp.MustCompile(`(?i)\bpostMessage\s*\(`)
	addEventListenerCall = regexp.MustCompile(`(?i)\baddEventListener\s*\(`)
	onMessageIdentifier  = regexp.MustCompile(`(?i)\bonmessage\b`)
	jsIdentifierPattern  = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	unsafeSrcdocPattern  = regexp.MustCompile(`(?i)(?:<\s*script\b|javascript\s*:|\son[a-z]+\s*=|\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\beval\s*\(|\bnew\s+Function\s*\()`)
)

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
// handler attributes, javascript: URLs, unsafe srcdoc, inline script DOM XSS
// sinks, unvalidated inbound message handlers, and wildcard postMessage
// targets for non-parent receivers. Input is bounded to 512 KiB.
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

	addFinding := func(fieldPath, detail, excerpt string, matchLine int, setsSink bool) {
		if len(result.findings) >= maxHTMLFindings {
			return
		}
		excerpt = excerptText(excerpt, maxExcerptBytes)
		key := fieldPath + "\x00" + detail + "\x00" + excerpt
		if seen[key] {
			return
		}
		seen[key] = true
		if setsSink {
			result.sink = true
			if result.excerpt == "" {
				result.excerpt = excerpt
			}
		}
		result.findings = append(result.findings, linttypes.Finding{
			RuleID:         RuleDOMXSSOrPostMessage,
			CheckID:        checkAppUI,
			Severity:       linttypes.SeverityHigh,
			Deterministic:  true,
			Title:          "DOM XSS sink, unvalidated message handler, or wildcard postMessage in MCP App HTML",
			Summary:        "An MCP App HTML resource contains an inline event handler, javascript: URL, dangerous DOM XSS sink in inline script, an unvalidated inbound message handler, or a wildcard postMessage target origin to a non-parent target that can execute injected script in the app iframe.",
			Remediation:    "Remove inline event handlers and javascript: URLs, avoid innerHTML/outerHTML/document.write/eval/string timer sinks, validate event.origin or event.source in message handlers, and pass an explicit target origin to non-parent postMessage calls instead of \"*\".",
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
						true,
					)
				}
				if javascriptURLAttrs[key] && isJavascriptURL(attr.Val) {
					addFinding(
						tag+"["+key+"]",
						"javascript: URL in <"+tag+"> "+key+" attribute",
						attr.Val,
						tokenLine,
						true,
					)
				}
				if key == "srcdoc" && unsafeSrcdocPattern.MatchString(attr.Val) {
					addFinding(
						tag+"[srcdoc]",
						"unsafe srcdoc attribute on <"+tag+">",
						attr.Val,
						tokenLine,
						true,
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
	name   string
	start  int
	end    int
	sink   bool
	detail string
}

func scanScriptText(text string, startLine int, add func(fieldPath, detail, excerpt string, matchLine int, setsSink bool)) {
	if text == "" {
		return
	}
	var matches []scriptMatch
	for _, pattern := range scriptSinkPatterns {
		locations := pattern.re.FindAllStringIndex(text, 32)
		for _, loc := range locations {
			matches = append(matches, scriptMatch{name: pattern.name, start: loc[0], end: loc[1], sink: true})
		}
	}
	matches = append(matches, findWildcardPostMessages(text)...)
	matches = append(matches, findMessageHandlers(text)...)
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
		detail := match.detail
		if detail == "" {
			detail = "DOM XSS sink in inline script: " + match.name
		}
		add(fieldPath, detail, excerpt, matchLine, match.sink)
	}
}

// findWildcardPostMessages detects postMessage calls whose targetOrigin
// (second argument, with or without a third transfer argument) is a literal
// "*", including nested calls in the message argument. Outbound wildcard
// sends to parent/top frames are exempt because sandboxed MCP App iframes have
// opaque origins and cannot know the host origin at build time. Findings for
// outbound-only wildcard sends to non-parent targets do not set result.sink.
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
		if target != `'*'` && target != `"*"` {
			continue
		}
		receiver := postMessageReceiver(text, loc[0])
		if isParentPostMessageReceiver(receiver) {
			continue
		}
		detail := "wildcard postMessage target origin for non-parent receiver in inline script"
		if receiver == "" {
			detail = "wildcard postMessage target origin in inline script"
		}
		matches = append(matches, scriptMatch{
			name:   "postMessage",
			start:  loc[0],
			end:    closeParen + 1,
			sink:   false,
			detail: detail,
		})
	}
	return matches
}

// postMessageReceiver extracts the receiver expression immediately before a
// postMessage call, returning "" for bare postMessage(...) calls.
func postMessageReceiver(text string, callStart int) string {
	i := callStart - 1
	for i >= 0 && isJSSpace(text[i]) {
		i--
	}
	if i < 0 || text[i] != '.' {
		return ""
	}
	i--
	if i >= 0 && text[i] == '?' {
		i--
	}
	for i >= 0 && isJSSpace(text[i]) {
		i--
	}
	if i < 0 {
		return ""
	}
	end := i + 1
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	for i >= 0 {
		c := text[i]
		switch c {
		case ')':
			parenDepth++
			i--
			continue
		case '(':
			if parenDepth > 0 {
				parenDepth--
				i--
				continue
			}
		case ']':
			bracketDepth++
			i--
			continue
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
				i--
				continue
			}
		case '}':
			braceDepth++
			i--
			continue
		case '{':
			if braceDepth > 0 {
				braceDepth--
				i--
				continue
			}
		}
		if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
			if isJSIdentChar(c) || c == '.' {
				i--
				continue
			}
			if c == '?' && i > 0 && text[i-1] == '.' {
				i -= 2
				continue
			}
			break
		}
		i--
	}
	return strings.TrimSpace(text[i+1 : end])
}

func isParentPostMessageReceiver(receiver string) bool {
	receiver = strings.TrimSpace(receiver)
	if receiver == "" {
		return false
	}
	receiver = strings.ReplaceAll(receiver, "?.", ".")
	receiver = strings.Join(strings.Fields(receiver), "")
	parts := strings.Split(receiver, ".")
	if len(parts) == 0 {
		return false
	}
	if parts[0] == "window" || parts[0] == "self" || parts[0] == "globalThis" {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if part != "parent" && part != "top" {
			return false
		}
	}
	return true
}

type argSpan struct {
	text  string
	start int
	end   int
}

func splitTopLevelArgSpans(args string) []argSpan {
	var spans []argSpan
	depth := 0
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(args, i)
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				spans = append(spans, argSpan{text: args[start:i], start: start, end: i})
				start = i + 1
			}
		}
	}
	spans = append(spans, argSpan{text: args[start:], start: start, end: len(args)})
	return spans
}

func splitTopLevelArgs(args string) []string {
	spans := splitTopLevelArgSpans(args)
	parts := make([]string, len(spans))
	for i, span := range spans {
		parts[i] = span.text
	}
	return parts
}

func skipJSString(text string, start int) int {
	quote := text[start]
	for i := start + 1; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) {
			i++
			continue
		}
		if c == quote {
			return i
		}
	}
	return len(text) - 1
}

func matchingPair(text string, open int, openCh, closeCh byte) int {
	if open < 0 || open >= len(text) || text[open] != openCh {
		return -1
	}
	depth := 0
	for i := open; i < len(text); i++ {
		c := text[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(text, i)
			continue
		}
		if c == '/' && i+1 < len(text) {
			if text[i+1] == '/' {
				i += 2
				for i < len(text) && text[i] != '\n' {
					i++
				}
				continue
			}
			if text[i+1] == '*' {
				i += 2
				for i+1 < len(text) && (text[i] != '*' || text[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		switch c {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func matchingParen(text string, open int) int {
	return matchingPair(text, open, '(', ')')
}

func isMessageEventLiteral(arg string) bool {
	s := strings.TrimSpace(arg)
	if len(s) < 2 {
		return false
	}
	quote := s[0]
	if quote != '\'' && quote != '"' && quote != '`' {
		return false
	}
	if s[len(s)-1] != quote {
		return false
	}
	return strings.EqualFold(s[1:len(s)-1], "message")
}

type parsedHandler struct {
	param     string
	rawParams string
	body      string
	consumed  int
	ok        bool
}

func findMessageHandlers(text string) []scriptMatch {
	var matches []scriptMatch
	for _, loc := range addEventListenerCall.FindAllStringIndex(text, 32) {
		open := loc[1] - 1
		close := matchingParen(text, open)
		if close < 0 {
			continue
		}
		spans := splitTopLevelArgSpans(text[open+1 : close])
		if len(spans) < 2 || !isMessageEventLiteral(spans[0].text) {
			continue
		}
		hStart, hEnd := trimSpan(text, open+1+spans[1].start, open+1+spans[1].end)
		if hStart >= hEnd {
			continue
		}
		handler := resolveHandler(text, text[hStart:hEnd], 0)
		if handler.ok && handlerValidatesMessageSource(handler) {
			continue
		}
		sink := true
		if handler.ok && isPureJSONRPCResponseDispatch(handler) {
			sink = false
		}
		matches = append(matches, scriptMatch{
			name:   "message-handler",
			start:  loc[0],
			end:    close + 1,
			sink:   sink,
			detail: "unvalidated inbound message handler in inline script",
		})
	}
	for _, loc := range onMessageIdentifier.FindAllStringIndex(text, 32) {
		if isOnMessageDeclaration(text, loc[0]) {
			continue
		}
		j := loc[1]
		for j < len(text) && isJSSpace(text[j]) {
			j++
		}
		if j >= len(text) || text[j] != '=' {
			continue
		}
		if j+1 < len(text) && (text[j+1] == '=' || text[j+1] == '>') {
			continue
		}
		rhsStart := j + 1
		for rhsStart < len(text) && isJSSpace(text[rhsStart]) {
			rhsStart++
		}
		if rhsStart >= len(text) {
			continue
		}
		rhsEnd := expressionEnd(text, rhsStart)
		rhsStart, rhsEnd = trimSpan(text, rhsStart, rhsEnd)
		if rhsStart >= rhsEnd {
			continue
		}
		expr := text[rhsStart:rhsEnd]
		if isNullishHandler(expr) {
			continue
		}
		handler := resolveHandler(text, expr, 0)
		if handler.ok && handlerValidatesMessageSource(handler) {
			continue
		}
		sink := true
		if handler.ok && isPureJSONRPCResponseDispatch(handler) {
			sink = false
		}
		matches = append(matches, scriptMatch{
			name:   "message-handler",
			start:  loc[0],
			end:    rhsEnd,
			sink:   sink,
			detail: "unvalidated inbound message handler in inline script",
		})
	}
	return matches
}

func isOnMessageDeclaration(text string, start int) bool {
	i := start - 1
	for i >= 0 && isJSSpace(text[i]) {
		i--
	}
	if i < 0 {
		return false
	}
	if text[i] == '.' {
		return false
	}
	end := i + 1
	for i >= 0 && isJSIdentChar(text[i]) {
		i--
	}
	switch text[i+1 : end] {
	case "const", "let", "var", "function", "class":
		return true
	default:
		return false
	}
}

func isNullishHandler(expr string) bool {
	switch strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expr), ";")) {
	case "null", "undefined":
		return true
	default:
		return false
	}
}

func expressionEnd(text string, start int) int {
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	for i := start; i < len(text); i++ {
		c := text[i]
		if c == '\'' || c == '"' || c == '`' {
			i = skipJSString(text, i)
			continue
		}
		if c == '/' && i+1 < len(text) {
			if text[i+1] == '/' {
				i += 2
				for i < len(text) && text[i] != '\n' {
					i++
				}
				continue
			}
			if text[i+1] == '*' {
				i += 2
				for i+1 < len(text) && (text[i] != '*' || text[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			} else {
				return i
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			} else {
				return i
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			} else {
				return i
			}
		case ';', '\n':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				return i
			}
		}
	}
	return len(text)
}

func resolveHandler(text, expr string, depth int) parsedHandler {
	if depth > 2 {
		return parsedHandler{}
	}
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return parsedHandler{}
	}
	if isJSIdentifier(trimmed) {
		return resolveNamedHandler(text, trimmed, depth+1)
	}
	return parseHandlerSubstring(trimmed)
}

func resolveNamedHandler(text, name string, depth int) parsedHandler {
	if depth > 2 {
		return parsedHandler{}
	}
	fnPattern := regexp.MustCompile(`\bfunction\s+` + regexp.QuoteMeta(name) + `\s*\(`)
	if loc := fnPattern.FindStringIndex(text); loc != nil {
		end := expressionEnd(text, loc[0])
		if h := parseHandlerSubstring(text[loc[0]:end]); h.ok {
			return h
		}
	}
	varPattern := regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=`)
	if loc := varPattern.FindStringIndex(text); loc != nil {
		rhsStart := loc[1]
		for rhsStart < len(text) && isJSSpace(text[rhsStart]) {
			rhsStart++
		}
		rhsEnd := expressionEnd(text, rhsStart)
		rhs := strings.TrimSpace(text[rhsStart:rhsEnd])
		if isJSIdentifier(rhs) {
			return resolveNamedHandler(text, rhs, depth+1)
		}
		if h := parseHandlerSubstring(rhs); h.ok {
			return h
		}
	}
	return parsedHandler{}
}

func parseHandlerSubstring(expr string) parsedHandler {
	trimmed := strings.TrimSpace(expr)
	for strings.HasSuffix(trimmed, ";") {
		trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, ";"))
	}
	for strings.HasPrefix(trimmed, "(") && strings.HasSuffix(trimmed, ")") {
		if matchingParen(trimmed, 0) != len(trimmed)-1 {
			break
		}
		trimmed = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	}
	return parseHandlerExpression(trimmed)
}

func parseHandlerExpression(expr string) parsedHandler {
	i := 0
	for i < len(expr) && isJSSpace(expr[i]) {
		i++
	}
	if startsJSKeyword(expr[i:], "async") {
		j := i + len("async")
		if j < len(expr) && isJSSpace(expr[j]) {
			i = j
			for i < len(expr) && isJSSpace(expr[i]) {
				i++
			}
		}
	}
	if startsJSKeyword(expr[i:], "function") {
		i += len("function")
		for i < len(expr) && isJSSpace(expr[i]) {
			i++
		}
		if i < len(expr) && isJSIdentStart(expr[i]) {
			for i < len(expr) && isJSIdentChar(expr[i]) {
				i++
			}
			for i < len(expr) && isJSSpace(expr[i]) {
				i++
			}
		}
		if i >= len(expr) || expr[i] != '(' {
			return parsedHandler{}
		}
		closeParen := matchingParen(expr, i)
		if closeParen < 0 {
			return parsedHandler{}
		}
		rawParams := expr[i+1 : closeParen]
		i = closeParen + 1
		for i < len(expr) && isJSSpace(expr[i]) {
			i++
		}
		if i >= len(expr) || expr[i] != '{' {
			return parsedHandler{}
		}
		closeBrace := matchingPair(expr, i, '{', '}')
		if closeBrace < 0 {
			return parsedHandler{}
		}
		return parsedHandler{
			param:     extractHandlerParam(rawParams),
			rawParams: rawParams,
			body:      expr[i+1 : closeBrace],
			consumed:  closeBrace + 1,
			ok:        true,
		}
	}
	var rawParams string
	switch {
	case i < len(expr) && expr[i] == '(':
		closeParen := matchingParen(expr, i)
		if closeParen < 0 {
			return parsedHandler{}
		}
		rawParams = expr[i+1 : closeParen]
		i = closeParen + 1
	case i < len(expr) && isJSIdentStart(expr[i]):
		start := i
		for i < len(expr) && isJSIdentChar(expr[i]) {
			i++
		}
		rawParams = expr[start:i]
	default:
		return parsedHandler{}
	}
	for i < len(expr) && isJSSpace(expr[i]) {
		i++
	}
	if i+1 >= len(expr) || expr[i] != '=' || expr[i+1] != '>' {
		return parsedHandler{}
	}
	i += 2
	for i < len(expr) && isJSSpace(expr[i]) {
		i++
	}
	if i >= len(expr) {
		return parsedHandler{}
	}
	if expr[i] == '{' {
		closeBrace := matchingPair(expr, i, '{', '}')
		if closeBrace < 0 {
			return parsedHandler{}
		}
		return parsedHandler{
			param:     extractHandlerParam(rawParams),
			rawParams: rawParams,
			body:      expr[i+1 : closeBrace],
			consumed:  closeBrace + 1,
			ok:        true,
		}
	}
	return parsedHandler{
		param:     extractHandlerParam(rawParams),
		rawParams: rawParams,
		body:      expr[i:],
		consumed:  len(expr),
		ok:        true,
	}
}

func extractHandlerParam(rawParams string) string {
	s := strings.TrimSpace(rawParams)
	if s == "" || s[0] == '{' || s[0] == '[' {
		return ""
	}
	end := 0
	for end < len(s) && isJSIdentChar(s[end]) {
		end++
	}
	if end == 0 {
		return ""
	}
	return s[:end]
}

func handlerValidatesMessageSource(handler parsedHandler) bool {
	body := stripJSComments(handler.body)
	if strings.TrimSpace(body) == "" {
		return false
	}
	if !handler.ok {
		return false
	}
	param := handler.param
	if param != "" {
		fieldPattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(param) + `\s*(?:\?\.|\.)\s*(?:origin|source)\b`)
		if fieldPattern.MatchString(body) {
			return true
		}
		bracketPattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(param) + `\s*\[\s*['"](?:origin|source)['"]\s*\]`)
		if bracketPattern.MatchString(body) {
			return true
		}
		destructurePattern := regexp.MustCompile(`\{[^}]*\b(?:origin|source)\b[^}]*\}\s*=\s*` + regexp.QuoteMeta(param) + `\b`)
		if destructurePattern.MatchString(body) && regexp.MustCompile(`(?i)\b(?:origin|source)\b`).MatchString(body) {
			return true
		}
	}
	rawParams := strings.TrimSpace(handler.rawParams)
	if strings.Contains(rawParams, "origin") || strings.Contains(rawParams, "source") {
		if regexp.MustCompile(`(?i)\b(?:origin|source)\b`).MatchString(body) {
			return true
		}
	}
	if param == "" {
		if regexp.MustCompile(`(?i)\b(?:event|evt|e)\s*(?:\?\.|\.)\s*(?:origin|source)\b`).MatchString(body) {
			return true
		}
	}
	return false
}

func isPureJSONRPCResponseDispatch(handler parsedHandler) bool {
	code := stripJSComments(handler.body)
	if strings.TrimSpace(code) == "" {
		return false
	}
	for _, pattern := range scriptSinkPatterns {
		if pattern.re.MatchString(code) {
			return false
		}
	}
	lower := strings.ToLower(code)
	for _, forbidden := range []string{
		"document", "location", "navigator", "history", "localstorage", "sessionstorage",
		"indexeddb", "fetch(", "xmlhttprequest", "websocket", "eventsource", "postmessage",
		"textcontent", "innertext", "outertext", "setattribute", "getattribute",
		"appendchild", "insertbefore", "queryselector", "getelementbyid", "createelement",
		"alert(", "confirm(", "prompt(", "window.", "window[", "window?.", "eval(",
		"new function", ".srcdoc",
	} {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}
	jsonrpc := hasJSWord(code, "jsonrpc")
	hasID := hasJSWord(code, "id")
	hasResult := hasJSWord(code, "result")
	hasError := hasJSWord(code, "error")
	if hasJSWord(code, "method") {
		return false
	}
	if jsonrpc {
		if !hasID && !hasResult && !hasError {
			return false
		}
	} else if !hasID || (!hasResult && !hasError) {
		return false
	}
	if handler.param != "" {
		param := regexp.QuoteMeta(handler.param)
		usesData := regexp.MustCompile(`\b`+param+`\s*(?:\?\.|\.)\s*data\b`).MatchString(code) ||
			regexp.MustCompile(`\b`+param+`\s*\[\s*['"]data['"]\s*\]`).MatchString(code) ||
			strings.Contains(handler.rawParams, "data") ||
			regexp.MustCompile(`\{[^}]*\bdata\b[^}]*\}\s*=\s*`+param+`\b`).MatchString(code)
		if !usesData {
			return false
		}
	}
	return true
}

func stripJSComments(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\'' || c == '"' || c == '`' {
			end := skipJSString(text, i)
			out.WriteString(text[i : end+1])
			i = end
			continue
		}
		if c == '/' && i+1 < len(text) {
			if text[i+1] == '/' {
				i += 2
				for i < len(text) && text[i] != '\n' {
					i++
				}
				if i < len(text) {
					out.WriteByte('\n')
				}
				continue
			}
			if text[i+1] == '*' {
				i += 2
				for i+1 < len(text) && (text[i] != '*' || text[i+1] != '/') {
					i++
				}
				i++
				out.WriteByte(' ')
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func hasJSWord(text, word string) bool {
	return regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(word) + `\b`).MatchString(text)
}

func trimSpan(text string, start, end int) (int, int) {
	for start < end && isJSSpace(text[start]) {
		start++
	}
	for end > start && isJSSpace(text[end-1]) {
		end--
	}
	return start, end
}

func startsJSKeyword(text, keyword string) bool {
	if len(text) < len(keyword) || text[:len(keyword)] != keyword {
		return false
	}
	return len(text) == len(keyword) || !isJSIdentChar(text[len(keyword)])
}

func isJSIdentifier(s string) bool {
	return jsIdentifierPattern.MatchString(s)
}

func isJSIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isJSIdentChar(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

func isJSSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return true
	default:
		return false
	}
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
