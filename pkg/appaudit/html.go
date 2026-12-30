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
	postMessageCall      = regexp.MustCompile(`(?i)\bpostMessage\s*(?:\?\.\s*)?\(`)
	addEventListenerCall = regexp.MustCompile(`(?i)\baddEventListener\s*(?:\?\.\s*)?\(`)
	onMessageIdentifier  = regexp.MustCompile(`(?i)\bonmessage\b`)
	jsIdentifierPattern  = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	unsafeSrcdocPattern  = regexp.MustCompile(`(?i)(?:<\s*script\b|javascript\s*:|\son[a-z]+\s*=|\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\beval\s*\(|\bnew\s+Function\s*\()`)

	jsonrpcForbiddenIdentPattern = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_$])(?:document|location|navigator|history|localStorage|sessionStorage|indexedDB|cookieStore|XMLHttpRequest|WebSocket|EventSource|postMessage|textContent|innerText|outerText|setAttribute|getAttribute|appendChild|insertBefore|replaceChildren|removeChild|querySelector|querySelectorAll|getElementById|getElementsByClassName|getElementsByTagName|createElement|setHTMLUnsafe|setHTML|createContextualFragment|DOMParser|Worker|SharedWorker|ServiceWorker|eval|Function|globalThis|window|self|top|parent|opener|frames|fetch|alert|confirm|prompt|setTimeout|setInterval|setImmediate|queueMicrotask|Reflect|Proxy|sendBeacon|import)(?:[^A-Za-z0-9_$]|$)`)
	jsonrpcForbiddenAttrPattern  = regexp.MustCompile(`(?i)(?:\?\.|\.)\s*(?:src|href|srcdoc|action|formAction)\b`)
	jsonrpcNewErrorPattern       = regexp.MustCompile(`^\s*Error\s*\(`)
	jsonrpcDeclLHSPattern        = regexp.MustCompile(`^(?:const|let|var)\s+(?:[A-Za-z_$][A-Za-z0-9_$]*|\{[^}]*\})$`)
	jsonrpcMapGetBindPattern     = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*(?:(?:\?\.|\.)\s*get\s*\(|(?:\?\.)?\[)`)
	jsonrpcMapGetDestructPattern = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*(?:(?:\?\.|\.)\s*get\s*\(|(?:\?\.)?\[)`)
	trailingNormalizerPattern    = regexp.MustCompile(`(?i)\s*(?:\?\.|\.)\s*(?:toLowerCase|toUpperCase|trim)\s*\(\s*\)\s*$`)
	jsComparisonOpPattern        = regexp.MustCompile(`===|!==|==|!=`)
	regexPrefixKeywords          = map[string]bool{
		"return": true, "throw": true, "case": true, "delete": true,
		"void": true, "typeof": true, "instanceof": true, "in": true,
		"of": true, "new": true, "else": true, "do": true,
		"yield": true, "await": true, "export": true, "default": true,
		"extends": true,
	}
	preservedBracketProps = map[string]bool{
		"origin": true, "source": true, "jsonrpc": true,
		"id": true, "result": true, "error": true, "data": true,
	}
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
	commentMasked := maskJSCommentsPreserveOffsets(text)
	calls := postMessageCall.FindAllStringIndex(commentMasked, -1)
	for _, loc := range calls {
		openParen := loc[1] - 1
		closeParen := matchingParen(commentMasked, openParen)
		if closeParen < 0 {
			continue
		}
		args := splitTopLevelArgs(text[openParen+1 : closeParen])
		if len(args) < 2 || !isWildcardTargetOrigin(args[1]) {
			continue
		}
		receiver := postMessageReceiverMasked(commentMasked, loc[0])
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

func isWildcardTargetOrigin(arg string) bool {
	s := strings.TrimSpace(stripJSComments(arg))
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		if matchingParen(s, 0) != len(s)-1 {
			break
		}
		s = strings.TrimSpace(stripJSComments(s[1 : len(s)-1]))
	}
	return s == `'*'` || s == `"*"` || s == "`*`"
}

// postMessageReceiver extracts the receiver expression immediately before a
// postMessage call, returning "" for bare postMessage(...) calls.
func postMessageReceiver(text string, callStart int) string {
	if callStart <= 0 || callStart > len(text) {
		return ""
	}
	return postMessageReceiverMasked(maskJSCommentsPreserveOffsets(text[:callStart]), callStart)
}

func postMessageReceiverMasked(text string, callStart int) string {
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
	var segments []string
	for i >= 0 {
		segEnd := i + 1
		segStart := scanReceiverSegmentBackward(text, i)
		if segStart > i {
			break
		}
		seg := strings.TrimSpace(text[segStart:segEnd])
		if seg == "" {
			break
		}
		segments = append(segments, seg)
		i = segStart - 1
		for i >= 0 && isJSSpace(text[i]) {
			i--
		}
		if i < 0 || text[i] != '.' {
			break
		}
		i--
		if i >= 0 && text[i] == '?' {
			i--
		}
		for i >= 0 && isJSSpace(text[i]) {
			i--
		}
	}
	if len(segments) == 0 {
		return ""
	}
	// Reverse segments collected right-to-left into canonical dot-separated order.
	for l, r := 0, len(segments)-1; l < r; l, r = l+1, r-1 {
		segments[l], segments[r] = segments[r], segments[l]
	}
	return strings.Join(segments, ".")
}

func scanReceiverSegmentBackward(text string, endIdx int) int {
	i := endIdx
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	for i >= 0 {
		c := text[i]
		if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
			switch c {
			case ')':
				parenDepth++
				i--
				continue
			case ']':
				bracketDepth++
				i--
				continue
			case '}':
				braceDepth++
				i--
				continue
			default:
				if isJSIdentChar(c) {
					i--
					continue
				}
				return i + 1
			}
		}
		switch c {
		case ')':
			parenDepth++
		case '(':
			if parenDepth > 0 {
				parenDepth--
			} else {
				return i + 1
			}
		case ']':
			bracketDepth++
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
			} else {
				return i + 1
			}
		case '}':
			braceDepth++
		case '{':
			if braceDepth > 0 {
				braceDepth--
			} else {
				return i + 1
			}
		}
		i--
	}
	if parenDepth != 0 || bracketDepth != 0 || braceDepth != 0 {
		return endIdx + 1
	}
	return 0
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
	canStartRegex := true
	for i := 0; i < len(args); i++ {
		if next, skipped := advanceJSNonCode(args, i, &canStartRegex); skipped {
			i = next
			continue
		}
		switch args[i] {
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
	return skipJSStringDepth(text, start, 0)
}

func skipJSStringDepth(text string, start, depth int) int {
	quote := text[start]
	if quote != '`' {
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
	for i := start + 1; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) {
			i++
			continue
		}
		if c == '`' {
			return i
		}
		if c == '$' && i+1 < len(text) && text[i+1] == '{' && depth < 64 {
			i = skipJSTemplateExpr(text, i+2, depth+1)
			continue
		}
	}
	return len(text) - 1
}

func skipJSTemplateExpr(text string, start, depth int) int {
	braceDepth := 1
	canStartRegex := true
	for i := start; i < len(text); i++ {
		c := text[i]
		if c == '{' {
			braceDepth++
			canStartRegex = true
			continue
		}
		if c == '}' {
			braceDepth--
			if braceDepth == 0 {
				return i
			}
			canStartRegex = true
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			canStartRegex = false
			i = skipJSStringDepth(text, i, depth)
			continue
		}
		if next, skipped := advanceJSNonCode(text, i, &canStartRegex); skipped {
			i = next
		}
	}
	return len(text) - 1
}

func skipJSComment(text string, start int) (int, bool, bool) {
	if start+1 >= len(text) || text[start] != '/' {
		return start, false, false
	}
	if text[start+1] == '/' {
		i := start + 2
		for i < len(text) && text[i] != '\n' {
			i++
		}
		return i - 1, true, true
	}
	if text[start+1] == '*' {
		i := start + 2
		for i+1 < len(text) {
			if text[i] == '*' && text[i+1] == '/' {
				return i + 1, false, true
			}
			i++
		}
		return len(text) - 1, false, true
	}
	return start, false, false
}

func skipJSRegexLiteral(text string, start int) (int, bool) {
	if start >= len(text) || text[start] != '/' {
		return -1, false
	}
	if start+1 < len(text) && (text[start+1] == '/' || text[start+1] == '*') {
		return -1, false
	}
	inClass := false
	for i := start + 1; i < len(text); i++ {
		c := text[i]
		if c == '\n' || c == '\r' {
			return -1, false
		}
		if c == '\\' {
			if i+1 >= len(text) || text[i+1] == '\n' || text[i+1] == '\r' {
				return -1, false
			}
			i++
			continue
		}
		if c == '[' {
			inClass = true
			continue
		}
		if c == ']' && inClass {
			inClass = false
			continue
		}
		if c == '/' && !inClass {
			return i, true
		}
	}
	return -1, false
}

func isRegexPrefixKeyword(ident string) bool {
	return regexPrefixKeywords[ident]
}

// advanceJSNonCode skips strings, comments, regex literals, identifiers, and
// numbers while updating canStartRegex so callers scan tokens uniformly.
func advanceJSNonCode(text string, i int, canStartRegex *bool) (int, bool) {
	c := text[i]
	if c == '\'' || c == '"' || c == '`' {
		*canStartRegex = false
		return skipJSString(text, i), true
	}
	if c == '/' {
		if end, _, ok := skipJSComment(text, i); ok {
			return end, true
		}
		if *canStartRegex {
			if end, ok := skipJSRegexLiteral(text, i); ok {
				*canStartRegex = false
				return end, true
			}
		}
		*canStartRegex = true
		return i, false
	}
	if isJSIdentStart(c) {
		j := i + 1
		for j < len(text) && isJSIdentChar(text[j]) {
			j++
		}
		*canStartRegex = isRegexPrefixKeyword(text[i:j]) && (i == 0 || text[i-1] != '.')
		return j - 1, true
	}
	if c >= '0' && c <= '9' {
		j := i + 1
		for j < len(text) && (isJSIdentChar(text[j]) || text[j] == '.') {
			j++
		}
		*canStartRegex = false
		return j - 1, true
	}
	if !isJSSpace(c) {
		*canStartRegex = regexStateAfterPunct(text, i, c)
	}
	return i, false
}

func regexStateAfterPunct(text string, i int, c byte) bool {
	switch c {
	case ')', ']':
		return false
	case '+', '-':
		// Postfix ++ / -- ends an expression (followed by / is division).
		return i == 0 || text[i-1] != c
	default:
		return true
	}
}

func matchingPair(text string, open int, openCh, closeCh byte) int {
	if open < 0 || open >= len(text) || text[open] != openCh {
		return -1
	}
	depth := 0
	canStartRegex := true
	for i := open; i < len(text); i++ {
		c := text[i]
		if c == openCh {
			depth++
			canStartRegex = true
			continue
		}
		if c == closeCh {
			depth--
			if depth == 0 {
				return i
			}
			canStartRegex = c == '{' || c == '}'
			continue
		}
		if next, skipped := advanceJSNonCode(text, i, &canStartRegex); skipped {
			i = next
		}
	}
	return -1
}

func matchingParen(text string, open int) int {
	return matchingPair(text, open, '(', ')')
}

func isMessageEventLiteral(arg string) bool {
	s := strings.TrimSpace(stripJSComments(arg))
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		if matchingParen(s, 0) != len(s)-1 {
			break
		}
		s = strings.TrimSpace(stripJSComments(s[1 : len(s)-1]))
	}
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
	commentMasked := maskJSCommentsPreserveOffsets(text)
	for _, loc := range addEventListenerCall.FindAllStringIndex(commentMasked, -1) {
		open := loc[1] - 1
		close := matchingParen(commentMasked, open)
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
		handler := resolveHandler(commentMasked, text[hStart:hEnd], 0)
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
	for _, loc := range onMessageIdentifier.FindAllStringIndex(commentMasked, -1) {
		if isOnMessageDeclaration(commentMasked, loc[0]) {
			continue
		}
		j := loc[1]
		for j < len(commentMasked) && isJSSpace(commentMasked[j]) {
			j++
		}
		if j >= len(commentMasked) || commentMasked[j] != '=' {
			continue
		}
		if j+1 < len(commentMasked) && (commentMasked[j+1] == '=' || commentMasked[j+1] == '>') {
			continue
		}
		rhsStart := j + 1
		for rhsStart < len(commentMasked) && isJSSpace(commentMasked[rhsStart]) {
			rhsStart++
		}
		if rhsStart >= len(commentMasked) {
			continue
		}
		rhsEnd := expressionEnd(commentMasked, rhsStart)
		rhsStart, rhsEnd = trimSpan(text, rhsStart, rhsEnd)
		if rhsStart >= rhsEnd {
			continue
		}
		expr := text[rhsStart:rhsEnd]
		if isNullishHandler(stripJSComments(expr)) {
			continue
		}
		handler := resolveHandler(commentMasked, expr, 0)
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
	canStartRegex := true
	for i := start; i < len(text); i++ {
		c := text[i]
		switch c {
		case '(':
			parenDepth++
			canStartRegex = true
			continue
		case ')':
			if parenDepth > 0 {
				parenDepth--
				canStartRegex = false
				continue
			}
			return i
		case '[':
			bracketDepth++
			canStartRegex = true
			continue
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
				canStartRegex = false
				continue
			}
			return i
		case '{':
			braceDepth++
			canStartRegex = true
			continue
		case '}':
			if braceDepth > 0 {
				braceDepth--
				canStartRegex = true
				continue
			}
			return i
		case ';', '\n':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				return i
			}
			canStartRegex = true
			continue
		}
		if next, skipped := advanceJSNonCode(text, i, &canStartRegex); skipped {
			i = next
		}
	}
	return len(text)
}

func resolveHandler(text, expr string, depth int) parsedHandler {
	if depth > 2 {
		return parsedHandler{}
	}
	trimmed := strings.TrimSpace(stripJSComments(expr))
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
		rhsStart, rhsEnd = trimSpan(text, rhsStart, rhsEnd)
		rhs := strings.TrimSpace(stripJSComments(text[rhsStart:rhsEnd]))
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
	trimmed := strings.TrimSpace(stripJSComments(expr))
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
	s := strings.TrimSpace(stripJSComments(rawParams))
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

const (
	jsIdentPre  = `(?:^|[^A-Za-z0-9_$.])`
	jsIdentPost = `(?:[^A-Za-z0-9_$]|$)`
)

type originSourceRefs struct {
	originCores []*regexp.Regexp
	sourceCores []*regexp.Regexp
}

func (r originSourceRefs) allCores() []*regexp.Regexp {
	all := make([]*regexp.Regexp, 0, len(r.originCores)+len(r.sourceCores))
	all = append(all, r.originCores...)
	all = append(all, r.sourceCores...)
	return all
}

func (r originSourceRefs) matchKind(expr string) (string, bool) {
	norm := unwrapOuterParens(expr)
	// Allow trivial string normalizers on origin/source prior to comparison.
	norm = trimTrailingNormalizerCall(norm)
	for _, re := range r.originCores {
		if re.MatchString(norm) {
			return "origin", true
		}
	}
	for _, re := range r.sourceCores {
		if re.MatchString(norm) {
			return "source", true
		}
	}
	return "", false
}

func trimTrailingNormalizerCall(expr string) string {
	return strings.TrimSpace(trailingNormalizerPattern.ReplaceAllString(expr, ""))
}

func unwrapOuterParens(expr string) string {
	s := strings.TrimSpace(expr)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		if matchingParen(s, 0) != len(s)-1 {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func collectOriginSourceRefs(rawParams, sanitized string) originSourceRefs {
	var refs originSourceRefs
	originVars := make(map[string]bool)
	sourceVars := make(map[string]bool)
	addVar := func(dst map[string]bool, name string) {
		if isJSIdentifier(name) {
			dst[name] = true
		}
	}

	param := extractHandlerParam(rawParams)
	trimmedParams := strings.TrimSpace(rawParams)
	if param == "" && strings.HasPrefix(trimmedParams, "{") && strings.HasSuffix(trimmedParams, "}") {
		oVars, sVars := extractDestructuredOriginSource(trimmedParams[1 : len(trimmedParams)-1])
		for _, v := range oVars {
			addVar(originVars, v)
		}
		for _, v := range sVars {
			addVar(sourceVars, v)
		}
	}

	if param != "" {
		qParam := regexp.QuoteMeta(param)
		for _, prop := range []string{"origin", "source"} {
			coreExpr := qParam + `(?:\s*(?:\?\.|\.)\s*` + prop + `|\s*\[\s*['"]` + prop + `['"]\s*\])`
			coreRe := regexp.MustCompile(`^` + coreExpr + `$`)
			if prop == "origin" {
				refs.originCores = append(refs.originCores, coreRe)
			} else {
				refs.sourceCores = append(refs.sourceCores, coreRe)
			}
			aliasRe := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + coreExpr + jsIdentPost)
			for _, m := range aliasRe.FindAllStringSubmatch(sanitized, -1) {
				if prop == "origin" {
					addVar(originVars, m[1])
				} else {
					addVar(sourceVars, m[1])
				}
			}
		}
		destructRe := regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*` + qParam + `(?:[^A-Za-z0-9_$.]|$)`)
		for _, m := range destructRe.FindAllStringSubmatch(sanitized, -1) {
			oVars, sVars := extractDestructuredOriginSource(m[1])
			for _, v := range oVars {
				addVar(originVars, v)
			}
			for _, v := range sVars {
				addVar(sourceVars, v)
			}
		}
	} else if trimmedParams == "" {
		for _, prop := range []string{"origin", "source"} {
			coreRe := regexp.MustCompile(`^(?:window\s*(?:\?\.|\.)\s*)?event\s*(?:\?\.|\.)\s*` + prop + `$`)
			if prop == "origin" {
				refs.originCores = append(refs.originCores, coreRe)
			} else {
				refs.sourceCores = append(refs.sourceCores, coreRe)
			}
		}
	}

	for v := range originVars {
		refs.originCores = append(refs.originCores, regexp.MustCompile(`^`+regexp.QuoteMeta(v)+`$`))
	}
	for v := range sourceVars {
		refs.sourceCores = append(refs.sourceCores, regexp.MustCompile(`^`+regexp.QuoteMeta(v)+`$`))
	}
	return refs
}

func extractDestructuredOriginSource(inner string) (originVars, sourceVars []string) {
	for _, span := range splitTopLevelArgs(inner) {
		item := strings.TrimSpace(span)
		if item == "" || strings.HasPrefix(item, "...") {
			continue
		}
		key, binding, ok := parseDestructureEntry(item)
		if !ok {
			continue
		}
		switch key {
		case "origin":
			originVars = append(originVars, binding)
		case "source":
			sourceVars = append(sourceVars, binding)
		}
	}
	return originVars, sourceVars
}

func parseDestructureEntry(item string) (key, binding string, ok bool) {
	if eqIdx := strings.IndexByte(item, '='); eqIdx >= 0 {
		item = strings.TrimSpace(item[:eqIdx])
	}
	if colonIdx := strings.IndexByte(item, ':'); colonIdx >= 0 {
		key = strings.TrimSpace(item[:colonIdx])
		binding = strings.TrimSpace(item[colonIdx+1:])
		if !isJSIdentifier(key) || !isJSIdentifier(binding) {
			return "", "", false
		}
		return key, binding, true
	}
	if !isJSIdentifier(item) {
		return "", "", false
	}
	return item, item, true
}

func coreExprFromAnchored(re *regexp.Regexp) string {
	s := re.String()
	s = strings.TrimPrefix(s, "^")
	s = strings.TrimSuffix(s, "$")
	return s
}

func handlerValidatesMessageSource(handler parsedHandler) bool {
	if !handler.ok {
		return false
	}
	rawParams := strings.TrimSpace(stripJSComments(handler.rawParams))
	sanitized := sanitizeJSForAnalysis(handler.body)
	if strings.TrimSpace(sanitized) == "" {
		return false
	}
	refs := collectOriginSourceRefs(rawParams, sanitized)
	allCores := refs.allCores()
	if len(allCores) == 0 {
		return false
	}

	if hasValidOriginComparison(sanitized, refs) {
		return true
	}
	for _, coreRe := range allCores {
		core := coreExprFromAnchored(coreRe)
		allowlistRe := regexp.MustCompile(`\.(?:includes|has|test)\s*\(\s*` + core + `\s*\)`)
		if allowlistRe.MatchString(sanitized) {
			return true
		}
		indexOfRe := regexp.MustCompile(`\.indexOf\s*\(\s*` + core + `\s*\)\s*(?:!==|!=|===|==|>=|<=|<|>)\s*-?[0-9]+`)
		if indexOfRe.MatchString(sanitized) {
			return true
		}
		strMethodRe := regexp.MustCompile(jsIdentPre + core + `\s*(?:\?\.|\.)\s*(?:startsWith|endsWith|match)\s*\(([^)]+)\)`)
		for _, m := range strMethodRe.FindAllStringSubmatch(sanitized, -1) {
			if !isBrokenOriginValue(m[1]) {
				return true
			}
		}
		newURLRe := regexp.MustCompile(`\bnew\s+URL\s*\(\s*` + core + `\s*[,)]`)
		if newURLRe.MatchString(sanitized) {
			return true
		}
		helperRe := regexp.MustCompile(jsIdentPre + `(?:[A-Za-z_$][A-Za-z0-9_$]*\s*(?:\?\.|\.)\s*)?(?:is|check|verify|validate|assert|allow(?:ed)?|trust(?:ed)?)[A-Za-z0-9_$]*\s*\(\s*` + core + `\s*[,)]`)
		if helperRe.MatchString(sanitized) {
			return true
		}
		switchRe := regexp.MustCompile(`\bswitch\s*\(\s*` + core + `\s*\)\s*\{[^}]*\bcase\s+(?:"__STR__"|'__STR__'|` + "`__STR__`" + `|[A-Za-z_$][A-Za-z0-9_$.]*)`)
		if switchRe.MatchString(sanitized) {
			return true
		}
	}
	return false
}

func hasValidOriginComparison(sanitized string, refs originSourceRefs) bool {
	for _, op := range jsComparisonOpPattern.FindAllStringIndex(sanitized, -1) {
		lhs := extractOperandLeft(sanitized, op[0])
		rhs := extractOperandRight(sanitized, op[1])
		lKind, lIsRef := refs.matchKind(lhs)
		rKind, rIsRef := refs.matchKind(rhs)
		if !lIsRef && !rIsRef {
			continue
		}
		// Reject self-comparisons like event.origin === event.origin or origin === event.origin.
		if lIsRef && rIsRef && lKind == rKind {
			continue
		}
		other := rhs
		if !lIsRef {
			other = lhs
		}
		if isBrokenOriginValue(other) {
			continue
		}
		return true
	}
	return false
}

func extractOperandLeft(text string, opStart int) string {
	parenDepth := 0
	bracketDepth := 0
	i := opStart - 1
	for i >= 0 {
		c := text[i]
		switch c {
		case ')':
			parenDepth++
		case '(':
			if parenDepth > 0 {
				parenDepth--
			} else {
				return strings.TrimSpace(text[i+1 : opStart])
			}
		case ']':
			bracketDepth++
		case '[':
			if bracketDepth > 0 {
				bracketDepth--
			} else {
				return strings.TrimSpace(text[i+1 : opStart])
			}
		case ';', '{', '}', ',', ':', '=', '&', '|', '\n':
			if parenDepth == 0 && bracketDepth == 0 {
				return strings.TrimSpace(text[i+1 : opStart])
			}
		case '?':
			if parenDepth == 0 && bracketDepth == 0 && (i+1 >= len(text) || text[i+1] != '.') {
				return strings.TrimSpace(text[i+1 : opStart])
			}
		case '!':
			// Stop at logical negation (!x === y) unless part of !== / !=.
			if parenDepth == 0 && bracketDepth == 0 {
				return strings.TrimSpace(text[i+1 : opStart])
			}
		}
		i--
	}
	return strings.TrimSpace(text[:opStart])
}

func extractOperandRight(text string, opEnd int) string {
	parenDepth := 0
	bracketDepth := 0
	for i := opEnd; i < len(text); i++ {
		c := text[i]
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			} else {
				return strings.TrimSpace(text[opEnd:i])
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			} else {
				return strings.TrimSpace(text[opEnd:i])
			}
		case ';', '{', '}', ',', ':', '=', '&', '|', '\n':
			if parenDepth == 0 && bracketDepth == 0 {
				return strings.TrimSpace(text[opEnd:i])
			}
		case '?':
			if parenDepth == 0 && bracketDepth == 0 && (i+1 >= len(text) || text[i+1] != '.') {
				return strings.TrimSpace(text[opEnd:i])
			}
		}
	}
	return strings.TrimSpace(text[opEnd:])
}

func isBrokenOriginValue(expr string) bool {
	s := unwrapOuterParens(expr)
	switch s {
	case "", `""`, `''`, "``", `"*"`, `'*'`, "`*`", `"null"`, `'null'`, "`null`",
		"null", "undefined", "true", "false", "0", "1", "NaN":
		return true
	default:
		return false
	}
}

func isPureJSONRPCResponseDispatch(handler parsedHandler) bool {
	if !handler.ok {
		return false
	}
	code := stripJSComments(handler.body)
	sanitized := sanitizeJSForAnalysis(handler.body)
	if strings.TrimSpace(sanitized) == "" {
		return false
	}
	for _, pattern := range scriptSinkPatterns {
		if pattern.re.MatchString(code) || pattern.re.MatchString(sanitized) {
			return false
		}
	}
	if jsonrpcForbiddenIdentPattern.MatchString(sanitized) || jsonrpcForbiddenAttrPattern.MatchString(sanitized) {
		return false
	}
	if hasDisallowedNewExpression(sanitized) || hasNonDeclarationAssignment(sanitized) {
		return false
	}
	if hasJSWord(sanitized, "method") {
		return false
	}
	if !hasAllowedJSONRPCCallsOnly(sanitized) {
		return false
	}

	hasJSONRPC := hasStructuralJSONRPCProp(sanitized, "jsonrpc")
	hasID := hasStructuralJSONRPCProp(sanitized, "id")
	hasResult := hasStructuralJSONRPCProp(sanitized, "result")
	hasError := hasStructuralJSONRPCProp(sanitized, "error")
	if hasJSONRPC {
		if !hasID && !hasResult && !hasError {
			return false
		}
	} else if !hasID || (!hasResult && !hasError) {
		return false
	}

	rawParams := strings.TrimSpace(stripJSComments(handler.rawParams))
	if param := extractHandlerParam(rawParams); param != "" {
		qParam := regexp.QuoteMeta(param)
		usesData := regexp.MustCompile(jsIdentPre+qParam+`\s*(?:\?\.|\.)\s*data`+jsIdentPost).MatchString(sanitized) ||
			regexp.MustCompile(jsIdentPre+qParam+`\s*\[\s*['"]data['"]\s*\]`).MatchString(sanitized) ||
			regexp.MustCompile(`\b(?:const|let|var)\s*\{[^}]*(?:^|[^A-Za-z0-9_$])data\s*(?:[:,}=]|$)[^}]*\}\s*=\s*`+qParam+jsIdentPost).MatchString(sanitized)
		if !usesData {
			return false
		}
	} else if strings.HasPrefix(rawParams, "{") && strings.HasSuffix(rawParams, "}") {
		if !hasDestructuredKey(rawParams[1:len(rawParams)-1], "data") {
			return false
		}
	} else {
		return false
	}
	return true
}

func hasDestructuredKey(inner, target string) bool {
	for _, span := range splitTopLevelArgs(inner) {
		item := strings.TrimSpace(span)
		if item == "" || strings.HasPrefix(item, "...") {
			continue
		}
		key, _, ok := parseDestructureEntry(item)
		if ok && key == target {
			return true
		}
	}
	return false
}

func hasStructuralJSONRPCProp(sanitized, prop string) bool {
	q := regexp.QuoteMeta(prop)
	dotRe := regexp.MustCompile(`[A-Za-z0-9_$\]\)]\s*(?:\?\.|\.)\s*` + q + jsIdentPost)
	if dotRe.MatchString(sanitized) {
		return true
	}
	bracketRe := regexp.MustCompile(`[A-Za-z0-9_$\]\)]\s*\[\s*['"]` + q + `['"]\s*\]`)
	if bracketRe.MatchString(sanitized) {
		return true
	}
	destructRe := regexp.MustCompile(`\{([^}]*)\}`)
	for _, m := range destructRe.FindAllStringSubmatch(sanitized, -1) {
		if hasDestructuredKey(m[1], prop) {
			return true
		}
	}
	return false
}

func hasDisallowedNewExpression(sanitized string) bool {
	newRe := regexp.MustCompile(`\bnew\b`)
	for _, loc := range newRe.FindAllStringIndex(sanitized, -1) {
		if !jsonrpcNewErrorPattern.MatchString(sanitized[loc[1]:]) {
			return true
		}
	}
	return false
}

func hasNonDeclarationAssignment(sanitized string) bool {
	for i := 0; i < len(sanitized); i++ {
		if sanitized[i] != '=' {
			continue
		}
		// Skip ==, ===, !=, !==, <=, >=, =>.
		if i+1 < len(sanitized) && (sanitized[i+1] == '=' || sanitized[i+1] == '>') {
			i++
			continue
		}
		if i > 0 {
			switch sanitized[i-1] {
			case '=', '!', '<', '>':
				continue
			case '+', '-', '*', '/', '%', '&', '|', '^', '?':
				return true
			}
		}
		j := i - 1
		for j >= 0 && sanitized[j] != ';' && sanitized[j] != '{' && sanitized[j] != '}' && sanitized[j] != '(' {
			j--
		}
		// Handle `const { a } = ...` where `{` appears on the LHS of the declaration.
		lhsStart := j + 1
		if j >= 0 && sanitized[j] == '}' {
			k := j - 1
			for k >= 0 && sanitized[k] != '{' && sanitized[k] != ';' {
				k--
			}
			if k >= 0 && sanitized[k] == '{' {
				m := k - 1
				for m >= 0 && sanitized[m] != ';' && sanitized[m] != '{' && sanitized[m] != '}' && sanitized[m] != '(' {
					m--
				}
				lhsStart = m + 1
			}
		}
		lhs := strings.TrimSpace(sanitized[lhsStart:i])
		if !jsonrpcDeclLHSPattern.MatchString(lhs) {
			return true
		}
	}
	return false
}

func hasAllowedJSONRPCCallsOnly(sanitized string) bool {
	pendingVars := make(map[string]bool)
	for _, m := range jsonrpcMapGetBindPattern.FindAllStringSubmatch(sanitized, -1) {
		if !isMessageObjName(m[2]) {
			pendingVars[m[1]] = true
		}
	}
	for _, m := range jsonrpcMapGetDestructPattern.FindAllStringSubmatch(sanitized, -1) {
		if isMessageObjName(m[2]) {
			continue
		}
		for _, span := range splitTopLevelArgs(m[1]) {
			if _, binding, ok := parseDestructureEntry(strings.TrimSpace(span)); ok {
				pendingVars[binding] = true
			}
		}
	}

	canStartRegex := true
	for i := 0; i < len(sanitized); i++ {
		if sanitized[i] != '(' {
			if next, skipped := advanceJSNonCode(sanitized, i, &canStartRegex); skipped {
				i = next
			}
			continue
		}
		canStartRegex = true
		// Arrow parameter lists `(args) => ...` are not calls.
		if closeParen := matchingParen(sanitized, i); closeParen >= 0 {
			after := strings.TrimSpace(sanitized[closeParen+1:])
			if strings.HasPrefix(after, "=>") {
				continue
			}
		}
		k := i - 1
		for k >= 0 && isJSSpace(sanitized[k]) {
			k--
		}
		if k < 0 {
			continue
		}
		// Grouping parentheses after operators/delimiters are not calls.
		switch sanitized[k] {
		case '(', '[', '{', ',', ';', ':', '=', '!', '?', '&', '|', '+', '-', '*', '/', '%', '<', '>':
			continue
		}
		// Skip optional-chaining token `?.(` before checking callee.
		if sanitized[k] == '.' && k > 0 && sanitized[k-1] == '?' {
			k -= 2
			for k >= 0 && isJSSpace(sanitized[k]) {
				k--
			}
			if k < 0 {
				return false
			}
		}
		if !isJSIdentChar(sanitized[k]) {
			// Invoking non-identifier expression like `(0, eval)(...)` or `arr[0](...)`.
			return false
		}
		identEnd := k + 1
		identStart := k
		for identStart > 0 && isJSIdentChar(sanitized[identStart-1]) {
			identStart--
		}
		ident := sanitized[identStart:identEnd]
		beforeIdent := identStart - 1
		for beforeIdent >= 0 && isJSSpace(sanitized[beforeIdent]) {
			beforeIdent--
		}
		if beforeIdent >= 0 && sanitized[beforeIdent] == '.' {
			switch ident {
			case "get", "has", "delete":
				continue
			case "resolve", "reject":
				// Allow `pendingRequests.get(id)?.resolve(...)` or `pending.resolve(...)`.
				dotPos := beforeIdent
				if dotPos > 0 && sanitized[dotPos-1] == '?' {
					dotPos--
				}
				recvEnd := dotPos - 1
				for recvEnd >= 0 && isJSSpace(sanitized[recvEnd]) {
					recvEnd--
				}
				if recvEnd >= 0 && sanitized[recvEnd] == ')' {
					continue
				}
				if recvEnd >= 0 && isJSIdentChar(sanitized[recvEnd]) {
					recvStart := recvEnd
					for recvStart > 0 && isJSIdentChar(sanitized[recvStart-1]) {
						recvStart--
					}
					if pendingVars[sanitized[recvStart:recvEnd+1]] {
						continue
					}
				}
				return false
			default:
				return false
			}
		}
		// Control keywords and Error constructor are not function calls.
		switch ident {
		case "if", "while", "for", "switch", "catch", "return", "typeof", "void", "delete", "await", "throw":
			continue
		case "Error":
			// Only valid immediately after `new`.
			if beforeIdent >= 2 && identStart >= 4 {
				prefix := strings.TrimSpace(sanitized[:identStart])
				if strings.HasSuffix(prefix, "new") && (len(prefix) == 3 || !isJSIdentChar(prefix[len(prefix)-4])) {
					continue
				}
			}
			return false
		}
		if pendingVars[ident] {
			continue
		}
		return false
	}
	return true
}

func isMessageObjName(expr string) bool {
	base := strings.Split(strings.ReplaceAll(expr, "?.", "."), ".")[0]
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "event", "evt", "e", "data", "msg", "payload":
		return true
	default:
		return false
	}
}

type jsRewriteMode int

const (
	jsModePreserveOffsets jsRewriteMode = iota
	jsModeStripComments
	jsModeSanitize
)

func maskJSCommentsPreserveOffsets(text string) string {
	return rewriteJS(text, jsModePreserveOffsets)
}

func stripJSComments(text string) string {
	return rewriteJS(text, jsModeStripComments)
}

func sanitizeJSForAnalysis(text string) string {
	return rewriteJS(stripJSComments(text), jsModeSanitize)
}

func rewriteJS(text string, mode jsRewriteMode) string {
	var out strings.Builder
	out.Grow(len(text))
	canStartRegex := true
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\'' || c == '"' || c == '`' {
			end := skipJSString(text, i)
			if mode == jsModeSanitize {
				lit := text[i : end+1]
				unquoted := unquoteSimpleJSString(lit)
				switch {
				case unquoted == "*":
					out.WriteString(`"*"`)
				case unquoted == "":
					out.WriteString(`""`)
				case unquoted == "null":
					out.WriteString(`"null"`)
				case isPreservedBracketProperty(text, i, end, unquoted):
					out.WriteByte('"')
					out.WriteString(unquoted)
					out.WriteByte('"')
				default:
					out.WriteString(`"__STR__"`)
				}
			} else {
				out.WriteString(text[i : end+1])
			}
			canStartRegex = false
			i = end
			continue
		}
		if c == '/' {
			if mode != jsModeSanitize {
				if end, isLine, ok := skipJSComment(text, i); ok {
					switch mode {
					case jsModePreserveOffsets:
						for k := i; k <= end; k++ {
							if text[k] == '\n' {
								out.WriteByte('\n')
							} else {
								out.WriteByte(' ')
							}
						}
					case jsModeStripComments:
						if !isLine {
							out.WriteByte(' ')
						}
					}
					i = end
					continue
				}
			}
			if canStartRegex {
				if end, ok := skipJSRegexLiteral(text, i); ok {
					if mode == jsModeSanitize {
						out.WriteString(`/_RE_/`)
					} else {
						out.WriteString(text[i : end+1])
					}
					canStartRegex = false
					i = end
					continue
				}
			}
			out.WriteByte('/')
			canStartRegex = true
			continue
		}
		if isJSIdentStart(c) {
			j := i + 1
			for j < len(text) && isJSIdentChar(text[j]) {
				j++
			}
			out.WriteString(text[i:j])
			canStartRegex = isRegexPrefixKeyword(text[i:j]) && (i == 0 || text[i-1] != '.')
			i = j - 1
			continue
		}
		if c >= '0' && c <= '9' {
			j := i + 1
			for j < len(text) && (isJSIdentChar(text[j]) || text[j] == '.') {
				j++
			}
			out.WriteString(text[i:j])
			canStartRegex = false
			i = j - 1
			continue
		}
		out.WriteByte(c)
		if !isJSSpace(c) {
			canStartRegex = regexStateAfterPunct(text, i, c)
		}
	}
	return out.String()
}

func unquoteSimpleJSString(lit string) string {
	if len(lit) < 2 {
		return "__STR__"
	}
	inner := lit[1 : len(lit)-1]
	if lit[0] == '`' && strings.Contains(inner, "${") {
		return "__TPL__"
	}
	return inner
}

func isPreservedBracketProperty(code string, strStart, strEnd int, key string) bool {
	if !preservedBracketProps[key] {
		return false
	}
	j := strStart - 1
	for j >= 0 && isJSSpace(code[j]) {
		j--
	}
	if j < 0 || code[j] != '[' {
		return false
	}
	k := j - 1
	for k >= 0 && isJSSpace(code[k]) {
		k--
	}
	if k < 0 || (!isJSIdentChar(code[k]) && code[k] != ')' && code[k] != ']') {
		return false
	}
	m := strEnd + 1
	for m < len(code) && isJSSpace(code[m]) {
		m++
	}
	return m < len(code) && code[m] == ']'
}

func hasJSWord(text, word string) bool {
	return regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(word) + `\b`).MatchString(text)
}

func trimSpan(text string, start, end int) (int, int) {
	first := -1
	last := -1
	canStartRegex := true
	for i := start; i < end; i++ {
		c := text[i]
		if isJSSpace(c) {
			continue
		}
		if c == '/' {
			if cEnd, _, ok := skipJSComment(text, i); ok {
				if cEnd >= end {
					break
				}
				i = cEnd
				continue
			}
		}
		if first < 0 {
			first = i
		}
		if next, skipped := advanceJSNonCode(text[start:end], i-start, &canStartRegex); skipped {
			i = start + next
			if i >= end {
				i = end - 1
			}
		}
		last = i + 1
	}
	if first < 0 {
		return end, end
	}
	return first, last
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
