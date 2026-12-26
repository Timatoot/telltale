package skillaudit

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"

	"slices"
)

const (
	maxFrontmatterBytes = 64 << 10
	maxFrontmatterLines = 2000
	maxYAMLDepth        = 16
	maxYAMLListItems    = 2048
)

type frontmatterIssue struct {
	line   int
	kind   string
	detail string
}

type rawLine struct {
	num  int
	text string
}

type parsedFrontmatter struct {
	present       bool
	values        map[string]any
	keys          []string
	keyLines      map[string]int
	lineKeys      map[int]string
	rawByLine     map[int]string
	rawLines      []rawLine
	issues        []frontmatterIssue
	bodyStartLine int
}

func parseFrontmatter(content []byte) parsedFrontmatter {
	fm := parsedFrontmatter{
		values:    map[string]any{},
		keyLines:  map[string]int{},
		lineKeys:  map[int]string{},
		rawByLine: map[int]string{},
	}
	if len(content) == 0 {
		return fm
	}
	// Tolerate a leading UTF-8 BOM before the opening fence.
	if bytes.HasPrefix(content, []byte{0xEF, 0xBB, 0xBF}) {
		content = content[3:]
	}
	first, next, ok := nextRawLine(content, 0)
	if !ok || !isFrontmatterFence(first) {
		return fm
	}
	pos := next
	lineNum := 1
	totalBytes := len(first) + 1
	var interior []rawLine
	for {
		raw, nextPos, ok := nextRawLine(content, pos)
		if !ok {
			fm.issues = append(fm.issues, frontmatterIssue{
				line:   lineNum + 1,
				kind:   "missing_closing",
				detail: "frontmatter closing --- not found",
			})
			return fm
		}
		pos = nextPos
		lineNum++
		line := stripCarriageReturn(raw)
		totalBytes += len(raw) + 1
		if totalBytes > maxFrontmatterBytes {
			fm.rawByLine[lineNum] = line
			fm.issues = append(fm.issues, frontmatterIssue{
				line:   lineNum,
				kind:   "too_large",
				detail: "frontmatter exceeds 64 KiB limit",
			})
			return fm
		}
		if isFrontmatterFence(line) {
			fm.present = true
			fm.bodyStartLine = lineNum + 1
			break
		}
		if len(interior) >= maxFrontmatterLines {
			fm.rawByLine[lineNum] = line
			fm.issues = append(fm.issues, frontmatterIssue{
				line:   lineNum,
				kind:   "too_many_lines",
				detail: "frontmatter exceeds 2000 line limit",
			})
			return fm
		}
		interior = append(interior, rawLine{num: lineNum, text: line})
	}
	fm.rawLines = interior
	for _, line := range interior {
		fm.rawByLine[line.num] = line.text
	}
	yamlLines := buildYAMLLines(interior)
	rootIndent := 0
	if len(yamlLines) > 0 {
		rootIndent = yamlLines[0].indent
	}
	fm.keyLines, fm.lineKeys = computeFrontmatterKeys(interior, rootIndent)
	fm.issues = append(fm.issues, scanFrontmatterAnchors(interior)...)
	if len(yamlLines) > 0 {
		parser := &yamlParser{lines: yamlLines}
		if isSequenceLine(yamlLines[0].text) {
			parser.issues = append(parser.issues, frontmatterIssue{
				line:   yamlLines[0].num,
				kind:   "malformed",
				detail: "frontmatter root must be a mapping",
			})
		} else {
			if values, _ := parser.parseMap(0, rootIndent, 0); values != nil {
				fm.values = values
			}
		}
		fm.issues = append(fm.issues, parser.issues...)
		fm.keys = sortedFrontmatterKeys(fm.values)
	}
	return fm
}

func nextRawLine(data []byte, pos int) (string, int, bool) {
	if pos >= len(data) {
		return "", pos, false
	}
	if idx := bytes.IndexByte(data[pos:], '\n'); idx >= 0 {
		return string(data[pos : pos+idx]), pos + idx + 1, true
	}
	return string(data[pos:]), len(data), true
}

func stripCarriageReturn(line string) string {
	return strings.TrimSuffix(line, "\r")
}

func isFrontmatterFence(line string) bool {
	return strings.TrimRight(line, " \t\r") == "---"
}

type yamlLine struct {
	num    int
	indent int
	text   string
}

func splitIndent(line string) (int, string) {
	indent := 0
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		indent++
		i++
	}
	return indent, strings.TrimRight(line[i:], " \t")
}

func buildYAMLLines(interior []rawLine) []yamlLine {
	lines := make([]yamlLine, 0, len(interior))
	for _, raw := range interior {
		indent, text := splitIndent(raw.text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		lines = append(lines, yamlLine{num: raw.num, indent: indent, text: text})
	}
	return lines
}

func computeFrontmatterKeys(interior []rawLine, rootIndent int) (map[string]int, map[int]string) {
	keyLines := map[string]int{}
	lineKeys := map[int]string{}
	current := "frontmatter"
	for _, raw := range interior {
		indent, text := splitIndent(raw.text)
		if text == "" || strings.HasPrefix(text, "#") {
			lineKeys[raw.num] = current
			continue
		}
		if indent == rootIndent && !isSequenceLine(text) {
			if keyRaw, _, ok := splitKeyValue(text); ok {
				key := parseScalar(keyRaw)
				if key != "" {
					current = key
					if _, exists := keyLines[key]; !exists {
						keyLines[key] = raw.num
					}
				}
			}
		}
		lineKeys[raw.num] = current
	}
	return keyLines, lineKeys
}

func sortedFrontmatterKeys(values map[string]any) []string {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// scanFrontmatterAnchors flags YAML anchors (&name) and aliases (*name) while
// ignoring quoted scalars, comments, and block scalar content.
func scanFrontmatterAnchors(interior []rawLine) []frontmatterIssue {
	var issues []frontmatterIssue
	blockScalarIndent := -1
	for _, raw := range interior {
		indent, text := splitIndent(raw.text)
		if blockScalarIndent >= 0 {
			if text == "" || indent > blockScalarIndent {
				continue
			}
			blockScalarIndent = -1
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		checkText := text
		if keyRaw, rawValue, ok := splitKeyValue(text); ok {
			if _, isBlock := blockScalarHeader(stripInlineComment(strings.TrimSpace(rawValue))); isBlock {
				blockScalarIndent = indent
				checkText = keyRaw
			}
		} else if isSequenceLine(text) {
			rest := sequenceRest(text)
			if keyRaw, rawValue, ok := splitKeyValue(rest); ok {
				if _, isBlock := blockScalarHeader(stripInlineComment(strings.TrimSpace(rawValue))); isBlock {
					blockScalarIndent = indent
					checkText = keyRaw
				}
			}
		}
		tokens := findYAMLAnchorAliases(checkText)
		if len(tokens) > 0 {
			issues = append(issues, frontmatterIssue{
				line:   raw.num,
				kind:   "anchor_alias",
				detail: "YAML anchors/aliases are not permitted in SKILL.md frontmatter: " + strings.Join(tokens, ", "),
			})
		}
	}
	return issues
}

func findYAMLAnchorAliases(text string) []string {
	var tokens []string
	seen := map[string]bool{}
	quote := byte(0)
	escaped := false

scan:
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(text) && text[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '#':
			if i == 0 || text[i-1] == ' ' || text[i-1] == '\t' {
				break scan
			}
		case '&', '*':
			if !isYAMLAnchorPosition(text, i) {
				continue
			}
			if i+1 >= len(text) || !isYAMLAnchorStart(text[i+1]) {
				continue
			}
			j := i + 2
			for j < len(text) && isYAMLAnchorChar(text[j]) {
				j++
			}
			token := text[i:j]
			if !seen[token] {
				seen[token] = true
				tokens = append(tokens, token)
			}
			i = j - 1
		}
	}
	return tokens
}

func isYAMLAnchorPosition(text string, i int) bool {
	j := i - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t') {
		j--
	}
	if j < 0 {
		return true
	}
	switch text[j] {
	case ':', '[', ',', '{':
		return true
	case '-':
		return j == 0
	default:
		return false
	}
}

func isYAMLAnchorStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isYAMLAnchorChar(b byte) bool {
	return isYAMLAnchorStart(b) || b == '-' || b == '.'
}

func splitKeyValue(text string) (string, string, bool) {
	quote := byte(0)
	escaped := false
	depth := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(text) && text[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t') {
				key := strings.TrimSpace(text[:i])
				raw := strings.TrimSpace(text[i+1:])
				if key == "" {
					return "", "", false
				}
				return key, raw, true
			}
		}
	}
	return "", "", false
}

func stripInlineComment(raw string) string {
	quote := byte(0)
	escaped := false
	depth := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(raw) && raw[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case '#':
			if depth == 0 && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
				return strings.TrimRight(raw[:i], " \t")
			}
		}
	}
	return strings.TrimRight(raw, " \t")
}

func parseScalar(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 {
		return raw
	}
	if raw[0] == '"' && raw[len(raw)-1] == '"' {
		return unescapeYAMLDouble(raw[1 : len(raw)-1])
	}
	if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'")
	}
	return raw
}

func unescapeYAMLDouble(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case '0':
			b.WriteByte(0)
		case '\\', '"', '/':
			b.WriteByte(s[i])
		case 'u':
			if r, ok := parseHexRune(s, i+1, 4); ok {
				b.WriteRune(r)
				i += 4
			} else {
				b.WriteByte('u')
			}
		case 'U':
			if r, ok := parseHexRune(s, i+1, 8); ok {
				b.WriteRune(r)
				i += 8
			} else {
				b.WriteByte('U')
			}
		case 'x':
			if r, ok := parseHexRune(s, i+1, 2); ok {
				b.WriteRune(r)
				i += 2
			} else {
				b.WriteByte('x')
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func parseHexRune(s string, start, n int) (rune, bool) {
	if start+n > len(s) {
		return 0, false
	}
	var quoted strings.Builder
	quoted.WriteByte('"')
	switch n {
	case 2:
		quoted.WriteString(`\x`)
	case 4:
		quoted.WriteString(`\u`)
	case 8:
		quoted.WriteString(`\U`)
	default:
		return 0, false
	}
	quoted.WriteString(s[start : start+n])
	quoted.WriteByte('"')
	decoded, err := strconv.Unquote(quoted.String())
	if err != nil || len(decoded) == 0 {
		return 0, false
	}
	r, size := utf8.DecodeRuneInString(decoded)
	if r == utf8.RuneError && size <= 1 {
		return 0, false
	}
	if size != len(decoded) {
		return 0, false
	}
	return r, true
}

func parseInlineValue(raw string) any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "[") {
		if list, ok := parseInlineList(raw); ok {
			return list
		}
	}
	return parseScalar(raw)
}

func parseInlineList(raw string) ([]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return nil, false
	}
	inner := trimmed[1 : len(trimmed)-1]
	if strings.TrimSpace(inner) == "" {
		return []any{}, true
	}
	var items []any
	start := 0
	quote := byte(0)
	escaped := false
	depth := 0
	flush := func(end int) {
		if len(items) >= maxYAMLListItems {
			return
		}
		item := strings.TrimSpace(inner[start:end])
		if item == "" {
			return
		}
		items = append(items, parseScalar(item))
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(inner) && inner[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(len(inner))
	return items, true
}

func blockScalarHeader(raw string) (byte, bool) {
	if raw == "" || (raw[0] != '|' && raw[0] != '>') {
		return 0, false
	}
	for i := 1; i < len(raw); i++ {
		switch raw[i] {
		case '+', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		default:
			return 0, false
		}
	}
	return raw[0], true
}

func isSequenceLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ") || strings.HasPrefix(text, "-\t")
}

func sequenceRest(text string) string {
	if len(text) == 0 || text[0] != '-' {
		return ""
	}
	return strings.TrimLeft(text[1:], " \t")
}

type yamlParser struct {
	lines  []yamlLine
	issues []frontmatterIssue
}

func (p *yamlParser) parseBlock(i, indent, depth int) (any, int) {
	if depth > maxYAMLDepth || i >= len(p.lines) {
		return nil, i
	}
	if p.lines[i].indent > indent {
		indent = p.lines[i].indent
	}
	if isSequenceLine(p.lines[i].text) {
		return p.parseSequence(i, indent, depth)
	}
	return p.parseMap(i, indent, depth)
}

func (p *yamlParser) parseMap(i, indent, depth int) (map[string]any, int) {
	values := map[string]any{}
	for i < len(p.lines) {
		line := p.lines[i]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			i++
			continue
		}
		if isSequenceLine(line.text) {
			break
		}
		keyRaw, rawValue, ok := splitKeyValue(line.text)
		if !ok {
			i++
			continue
		}
		key := parseScalar(keyRaw)
		i++
		if key == "" {
			continue
		}
		val, next := p.parseValue(rawValue, i, indent, depth)
		if next < i {
			next = i
		}
		values[key] = val
		i = next
		if len(values) >= maxYAMLListItems {
			break
		}
	}
	return values, i
}

func (p *yamlParser) parseValue(raw string, next, ownerIndent, depth int) (any, int) {
	raw = stripInlineComment(strings.TrimSpace(raw))
	if raw != "" {
		if style, ok := blockScalarHeader(raw); ok {
			var parts []string
			i := next
			for i < len(p.lines) && p.lines[i].indent > ownerIndent {
				parts = append(parts, p.lines[i].text)
				i++
			}
			if style == '>' {
				return strings.Join(parts, " "), i
			}
			return strings.Join(parts, "\n"), i
		}
		return parseInlineValue(raw), next
	}
	if depth >= maxYAMLDepth {
		return nil, next
	}
	if next < len(p.lines) {
		if p.lines[next].indent > ownerIndent {
			return p.parseBlock(next, p.lines[next].indent, depth+1)
		}
		if p.lines[next].indent == ownerIndent && isSequenceLine(p.lines[next].text) {
			return p.parseSequence(next, ownerIndent, depth+1)
		}
	}
	return "", next
}

func (p *yamlParser) parseSequence(i, indent, depth int) ([]any, int) {
	if depth > maxYAMLDepth {
		return nil, i
	}
	var list []any
	for i < len(p.lines) {
		line := p.lines[i]
		if line.indent != indent || !isSequenceLine(line.text) {
			break
		}
		rest := sequenceRest(line.text)
		switch {
		case rest == "":
			i++
			if i < len(p.lines) && p.lines[i].indent > indent {
				val, next := p.parseBlock(i, p.lines[i].indent, depth+1)
				if next <= i {
					next = i + 1
				}
				list = append(list, val)
				i = next
			} else {
				list = append(list, "")
			}
		case hasMapEntry(rest):
			keyRaw, rawValue, _ := splitKeyValue(rest)
			itemIndent := indent + 2
			key := parseScalar(keyRaw)
			val, next := p.parseValue(rawValue, i+1, itemIndent, depth+1)
			if next <= i {
				next = i + 1
			}
			item := map[string]any{}
			if key != "" {
				item[key] = val
			}
			i = next
			for i < len(p.lines) && p.lines[i].indent > indent {
				if isSequenceLine(p.lines[i].text) {
					break
				}
				sub, nextMap := p.parseMap(i, p.lines[i].indent, depth+1)
				for k, v := range sub {
					if _, exists := item[k]; !exists {
						item[k] = v
					}
				}
				if nextMap <= i {
					i++
				} else {
					i = nextMap
				}
				if len(item) >= maxYAMLListItems {
					break
				}
			}
			list = append(list, item)
		default:
			list = append(list, parseInlineValue(rest))
			i++
		}
		if len(list) >= maxYAMLListItems {
			break
		}
	}
	return list, i
}

func hasMapEntry(text string) bool {
	_, _, ok := splitKeyValue(text)
	return ok
}
