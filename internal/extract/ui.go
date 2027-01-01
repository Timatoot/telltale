package extract

import (
	"context"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/pkg/appaudit"
)

const (
	maxUIScanFileBytes = 1 << 20
	maxUIScanLiterals  = 512
	maxUIScanMetas     = 128
	maxUILiteralBytes  = 512
	maxUIObjBytes      = 64 << 10
	maxUIObjDepth      = 16
	maxUIAssignLines   = 64
	maxUIHTMLPerRes    = 16
	maxUIHelperDepth   = 4
	maxUIResourceFiles = 128
)

type uiStringLiteral struct {
	value string
	line  int
}

type uiMetaLiteral struct {
	meta *appaudit.UIMeta
	line int
}

type uiSourceFile struct {
	path     string
	literals []uiStringLiteral
	metas    []uiMetaLiteral
	htmlRefs []ingest.UIHTMLPathRef
	imports  []string
}

// annotateUIAssets detects ui:// resource declarations, referenced static HTML
// paths, and _meta.ui tool/resource metadata in snapshotted source files. It
// performs bounded byte scanning only; parsed source CSTs are never retained.
func annotateUIAssets(ctx context.Context, snap *ingest.Snapshot, result *facts.Result) error {
	if snap == nil || snap.Root() == nil || result == nil {
		return nil
	}
	var files []uiSourceFile
	importIndex := ingest.NewUIImportIndex(snap.Files, snap.TSConfigs)
	for _, rel := range snap.Files {
		lang, ok := ingest.LanguageForPath(rel)
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := snap.Root().Lstat(rel)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxUIScanFileBytes {
			continue
		}
		data, err := snap.Root().ReadFile(rel)
		if err != nil {
			continue
		}
		literals, metas := scanUISource(data)
		htmlRefs, imports := importIndex.ScanUIHTMLSource(rel, lang, data)
		files = append(files, uiSourceFile{
			path:     rel,
			literals: literals,
			metas:    metas,
			htmlRefs: htmlRefs,
			imports:  imports,
		})
	}

	var resources []facts.UIResource
	resourceURIs := make(map[string][]int)
	addResource := func(res facts.UIResource) int {
		idx := len(resources)
		resources = append(resources, res)
		resourceURIs[res.URI] = append(resourceURIs[res.URI], idx)
		return idx
	}
	for _, r := range result.Resources {
		uri := strings.TrimSpace(r.URITemplate)
		if !isUIURI(uri) {
			continue
		}
		loc := copyLocation(r.SourceLocation)
		addResource(facts.UIResource{
			ResourceID:     r.ResourceID,
			URI:            uri,
			Name:           r.Name,
			SourceLocation: loc,
		})
	}
	for _, file := range files {
		for _, lit := range file.literals {
			if !isUIURI(lit.value) {
				continue
			}
			if _, exists := resourceURIs[lit.value]; exists {
				continue
			}
			addResource(facts.UIResource{
				ResourceID:     "ui:" + lit.value,
				URI:            lit.value,
				SourceLocation: &model.Location{Path: file.path, StartLine: lit.line, StartColumn: 1, EndLine: lit.line, EndColumn: 1},
			})
		}
	}

	toolMeta := make(map[string]*appaudit.UIMeta)
	toolMetaDist := make(map[string]int)
	resourceMetaDist := make(map[int]int)

	// Index tool locations by file and tool ids in deterministic order.
	toolsByFile := make(map[string][]int)
	for i, tool := range result.Tools {
		loc := tool.MetadataLocation()
		if loc == nil {
			continue
		}
		toolsByFile[loc.Path] = append(toolsByFile[loc.Path], i)
	}

	fileSet := make(map[string]bool, len(files))
	importsByFile := make(map[string][]string, len(files))
	for _, file := range files {
		fileSet[file.path] = true
		importsByFile[file.path] = file.imports
	}
	reachableFiles := make([][]string, len(resources))
	for i := range resources {
		reachableFiles[i] = uiResourceReachableFiles(resources[i].SourceLocation, importsByFile, fileSet)
	}
	htmlFiles := make(map[string]bool, len(snap.HTMLFiles))
	for _, rel := range snap.HTMLFiles {
		htmlFiles[rel] = true
	}
	normalizeHTML := func(candidate string) string {
		candidate = path.Clean(candidate)
		if htmlFiles[candidate] {
			return candidate
		}
		suffixMatch := ""
		ambiguous := false
		for _, rel := range snap.HTMLFiles {
			if rel != candidate && !strings.HasSuffix(rel, "/"+candidate) {
				continue
			}
			if suffixMatch != "" {
				ambiguous = true
				break
			}
			suffixMatch = rel
		}
		if suffixMatch != "" && !ambiguous {
			return suffixMatch
		}
		base := path.Base(candidate)
		match := ""
		for _, rel := range snap.HTMLFiles {
			if path.Base(rel) != base {
				continue
			}
			if match != "" {
				return ""
			}
			match = rel
		}
		return match
	}

	// Associate meta literals with the nearest resource URI literal or tool in
	// the same source file, and associate HTML literals with the nearest ui://
	// literal or any resource whose handler reaches the literal's file through
	// the bounded static import graph.
	for _, file := range files {
		uriLiterals := make([]uiStringLiteral, 0)
		for _, lit := range file.literals {
			if isUIURI(lit.value) {
				uriLiterals = append(uriLiterals, lit)
			}
		}

		for _, meta := range file.metas {
			bestKind := byte(0) // 'r' resource, 't' tool
			bestDist := maxUIAssignLines + 1
			bestURI := ""
			bestToolID := ""
			for _, uriLit := range uriLiterals {
				dist := absInt(meta.line - uriLit.line)
				if dist < bestDist {
					bestKind, bestDist, bestURI = 'r', dist, uriLit.value
				}
			}
			if indices, ok := toolsByFile[file.path]; ok {
				for _, idx := range indices {
					tool := result.Tools[idx]
					loc := tool.MetadataLocation()
					if loc == nil {
						continue
					}
					dist := absInt(meta.line - loc.StartLine)
					if dist < bestDist || (dist == bestDist && bestKind == 'r' && dist == 0) {
						bestKind, bestDist, bestToolID = 't', dist, tool.ToolID
					}
				}
			}
			if bestDist > maxUIAssignLines {
				continue
			}
			switch bestKind {
			case 'r':
				for _, idx := range resourceURIs[bestURI] {
					if prev, ok := resourceMetaDist[idx]; !ok || bestDist < prev {
						resources[idx].UIMeta = meta.meta
						resourceMetaDist[idx] = bestDist
					}
				}
			case 't':
				if prev, ok := toolMetaDist[bestToolID]; !ok || bestDist < prev {
					toolMeta[bestToolID] = meta.meta
					toolMetaDist[bestToolID] = bestDist
				}
			}
		}

		assignHTML := func(resourceIdx int, candidate string) {
			candidate = normalizeHTML(candidate)
			if candidate == "" || slices.Contains(resources[resourceIdx].HTMLPaths, candidate) {
				return
			}
			if len(resources[resourceIdx].HTMLPaths) >= maxUIHTMLPerRes {
				return
			}
			resources[resourceIdx].HTMLPaths = append(resources[resourceIdx].HTMLPaths, candidate)
		}

		if len(uriLiterals) > 0 {
			for _, ref := range file.htmlRefs {
				nearest := uriLiterals[0]
				bestDist := absInt(ref.Line - nearest.line)
				for _, uriLit := range uriLiterals[1:] {
					dist := absInt(ref.Line - uriLit.line)
					if dist < bestDist {
						nearest, bestDist = uriLit, dist
					}
				}
				if bestDist > maxUIAssignLines {
					continue
				}
				for _, idx := range resourceURIs[nearest.value] {
					assignHTML(idx, ref.Path)
				}
			}
		}
		if len(file.htmlRefs) > 0 {
			for i := range resources {
				if len(uriLiterals) > 0 && resources[i].SourceLocation != nil && resources[i].SourceLocation.Path == file.path {
					continue
				}
				if !slices.Contains(reachableFiles[i], file.path) {
					continue
				}
				for _, ref := range file.htmlRefs {
					assignHTML(i, ref.Path)
				}
			}
		}
	}

	for i := range resources {
		slices.Sort(resources[i].HTMLPaths)
		resources[i].HTMLPaths = slices.Compact(resources[i].HTMLPaths)
	}
	slices.SortFunc(resources, func(a, b facts.UIResource) int {
		if c := strings.Compare(a.URI, b.URI); c != 0 {
			return c
		}
		return strings.Compare(a.ResourceID, b.ResourceID)
	})
	result.UIResources = resources

	for _, tool := range result.Tools {
		if meta, ok := toolMeta[tool.ToolID]; ok {
			result.UITools = append(result.UITools, facts.UITool{
				ToolID: tool.ToolID,
				Name:   tool.Name,
				UIMeta: meta,
			})
		}
	}
	slices.SortFunc(result.UITools, func(a, b facts.UITool) int {
		if c := strings.Compare(a.ToolID, b.ToolID); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return nil
}

func copyLocation(loc *model.Location) *model.Location {
	if loc == nil {
		return nil
	}
	copied := *loc
	return &copied
}

func isUIURI(value string) bool {
	if len(value) <= 5 || !strings.EqualFold(value[:5], "ui://") {
		return false
	}
	rest := value[5:]
	if strings.ContainsAny(rest, " \t\r\n") {
		return false
	}
	return rest[0] != '/' && rest[0] != '?' && rest[0] != '#'
}

func looksLikeHTMLRef(value string) bool {
	if value == "" || len(value) > maxUILiteralBytes || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	if strings.Contains(value, "://") {
		return false
	}
	clean := value
	if idx := strings.IndexAny(clean, "?#"); idx >= 0 {
		clean = clean[:idx]
	}
	lower := strings.ToLower(clean)
	return strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
}

func uiResourceReachableFiles(loc *model.Location, imports map[string][]string, fileSet map[string]bool) []string {
	if loc == nil || loc.Path == "" || !fileSet[loc.Path] {
		return nil
	}
	type item struct {
		path  string
		depth int
	}
	visited := map[string]bool{loc.Path: true}
	out := []string{loc.Path}
	queue := []item{{path: loc.Path}}
	for head := 0; head < len(queue); head++ {
		current := queue[head]
		if current.depth >= maxUIHelperDepth {
			continue
		}
		for _, imported := range imports[current.path] {
			if !fileSet[imported] || visited[imported] {
				continue
			}
			if len(visited) >= maxUIResourceFiles {
				slices.Sort(out)
				return out
			}
			visited[imported] = true
			out = append(out, imported)
			queue = append(queue, item{path: imported, depth: current.depth + 1})
		}
	}
	slices.Sort(out)
	return out
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// scanUISource extracts bounded string literals and meta/_meta object literals
// while skipping comments and string contents. Triple-quoted Python strings are
// skipped so documentation prose does not create static findings.
func scanUISource(src []byte) ([]uiStringLiteral, []uiMetaLiteral) {
	var literals []uiStringLiteral
	var metas []uiMetaLiteral
	line := 1
	for i := 0; i < len(src); {
		if len(literals) >= maxUIScanLiterals && len(metas) >= maxUIScanMetas {
			break
		}
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			i = skipLineComment(src, i+2)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			next, added := skipBlockComment(src, i+2)
			line += added
			i = next
			continue
		}
		if c == '#' {
			i = skipLineComment(src, i+1)
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			if i+2 < len(src) && (c == '\'' || c == '"') && src[i+1] == c && src[i+2] == c {
				next, added := skipTripleQuoted(src, i+3, c)
				line += added
				i = next
				continue
			}
			value, next, added := parseQuotedLiteral(src, i)
			if next <= i {
				i++
				continue
			}
			if len(value) <= maxUILiteralBytes && (isUIURI(value) || looksLikeHTMLRef(value)) {
				literals = append(literals, uiStringLiteral{value: value, line: line})
			}
			line += added
			i = next
			continue
		}
		if isIdentStart(c) {
			start := i
			lineStart := line
			i++
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			ident := string(src[start:i])
			if (ident == "meta" || ident == "_meta") && (start == 0 || !isIdentPart(src[start-1])) {
				brace := skipSpaceAndComments(src, i)
				if brace < len(src) && (src[brace] == ':' || src[brace] == '=') {
					brace = skipSpaceAndComments(src, brace+1)
					if brace < len(src) && src[brace] == '{' {
						if object, end := parseObjectLiteral(src, brace); object != nil && end > brace && end <= brace+maxUIObjBytes {
							if meta, ok := uiMetaFromParsedMap(object); ok {
								metas = append(metas, uiMetaLiteral{meta: meta, line: lineStart})
								line += countNewlines(src[start:end])
								i = end
								continue
							}
						}
					}
				}
			}
			continue
		}
		if c == '{' || c == '[' {
			// Still scan string literals inside arbitrary objects/arrays.
			i++
			continue
		}
		i++
	}
	return literals, metas
}

func skipLineComment(src []byte, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(src []byte, i int) (int, int) {
	lines := 0
	for i+1 < len(src) {
		if src[i] == '\n' {
			lines++
		}
		if src[i] == '*' && src[i+1] == '/' {
			return i + 2, lines
		}
		i++
	}
	return len(src), lines
}

func skipTripleQuoted(src []byte, i int, quote byte) (int, int) {
	lines := 0
	for i+2 < len(src) {
		if src[i] == '\n' {
			lines++
		}
		if src[i] == quote && src[i+1] == quote && src[i+2] == quote {
			return i + 3, lines
		}
		i++
	}
	return len(src), lines
}

func parseQuotedLiteral(src []byte, start int) (string, int, int) {
	quote := src[start]
	var b strings.Builder
	lines := 0
	i := start + 1
	for i < len(src) {
		c := src[i]
		if c == quote {
			return b.String(), i + 1, lines
		}
		if c == '\\' && i+1 < len(src) {
			next := src[i+1]
			switch next {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(next)
			}
			i += 2
			continue
		}
		if c == '\n' {
			lines++
			if quote != '`' {
				return "", start, 0
			}
		}
		if b.Len() > maxUILiteralBytes*2 {
			return "", start, 0
		}
		b.WriteByte(c)
		i++
	}
	return "", start, 0
}

func countNewlines(data []byte) int {
	count := 0
	for _, b := range data {
		if b == '\n' {
			count++
		}
	}
	return count
}

func skipSpaceAndComments(src []byte, i int) int {
	for i < len(src) {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			i = skipLineComment(src, i+1)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			i = skipLineComment(src, i+2)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			var lines int
			i, lines = skipBlockComment(src, i+2)
			_ = lines
			continue
		}
		break
	}
	return i
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

type uiLiteralParser struct {
	src   []byte
	pos   int
	depth int
	steps int
}

func parseObjectLiteral(src []byte, brace int) (map[string]any, int) {
	if brace < 0 || brace >= len(src) || src[brace] != '{' {
		return nil, brace
	}
	limit := brace + maxUIObjBytes
	if limit > len(src) {
		limit = len(src)
	}
	p := &uiLiteralParser{src: src[:limit], pos: brace}
	value, ok := p.parseValue()
	if !ok {
		return nil, p.pos
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, p.pos
	}
	return object, p.pos
}

func (p *uiLiteralParser) skipSpace() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			p.pos++
			continue
		}
		if c == '#' {
			p.pos = skipLineComment(p.src, p.pos+1)
			continue
		}
		if c == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '/' {
			p.pos = skipLineComment(p.src, p.pos+2)
			continue
		}
		if c == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '*' {
			p.pos, _ = skipBlockComment(p.src, p.pos+2)
			continue
		}
		break
	}
}

func (p *uiLiteralParser) parseValue() (any, bool) {
	if p.depth > maxUIObjDepth || p.steps > 4096 {
		return nil, false
	}
	p.steps++
	p.skipSpace()
	if p.pos >= len(p.src) {
		return nil, false
	}
	switch c := p.src[p.pos]; c {
	case '{':
		p.depth++
		defer func() { p.depth-- }()
		p.pos++
		out := make(map[string]any)
		for {
			p.skipSpace()
			if p.pos >= len(p.src) {
				return nil, false
			}
			if p.src[p.pos] == '}' {
				p.pos++
				return out, true
			}
			key, ok := p.parseKey()
			if !ok {
				return nil, false
			}
			p.skipSpace()
			if p.pos >= len(p.src) || (p.src[p.pos] != ':' && p.src[p.pos] != '=') {
				return nil, false
			}
			p.pos++
			value, ok := p.parseValue()
			if !ok {
				return nil, false
			}
			out[key] = value
			p.skipSpace()
			if p.pos < len(p.src) && p.src[p.pos] == ',' {
				p.pos++
				continue
			}
		}
	case '[':
		p.depth++
		defer func() { p.depth-- }()
		p.pos++
		var out []any
		for {
			p.skipSpace()
			if p.pos >= len(p.src) {
				return nil, false
			}
			if p.src[p.pos] == ']' {
				p.pos++
				return out, true
			}
			value, ok := p.parseValue()
			if !ok {
				return nil, false
			}
			out = append(out, value)
			p.skipSpace()
			if p.pos < len(p.src) && p.src[p.pos] == ',' {
				p.pos++
				continue
			}
		}
	case '\'', '"', '`':
		value, next, _ := parseQuotedLiteral(p.src, p.pos)
		if next <= p.pos {
			return nil, false
		}
		p.pos = next
		return value, true
	default:
		start := p.pos
		for p.pos < len(p.src) {
			ch := p.src[p.pos]
			if ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				break
			}
			p.pos++
		}
		if p.pos == start {
			return nil, false
		}
		raw := string(p.src[start:p.pos])
		switch raw {
		case "true", "True":
			return true, true
		case "false", "False":
			return false, true
		case "null", "None":
			return nil, true
		}
		if n, err := strconv.ParseFloat(raw, 64); err == nil {
			return n, true
		}
		return raw, true
	}
}

func (p *uiLiteralParser) parseKey() (string, bool) {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return "", false
	}
	c := p.src[p.pos]
	if c == '\'' || c == '"' || c == '`' {
		value, next, _ := parseQuotedLiteral(p.src, p.pos)
		if next <= p.pos {
			return "", false
		}
		p.pos = next
		return value, true
	}
	if !isIdentStart(c) {
		return "", false
	}
	start := p.pos
	p.pos++
	for p.pos < len(p.src) && isIdentPart(p.src[p.pos]) {
		p.pos++
	}
	return string(p.src[start:p.pos]), true
}

func uiMetaFromParsedMap(object map[string]any) (*appaudit.UIMeta, bool) {
	rawUI, ok := object["ui"]
	if !ok {
		return nil, false
	}
	uiMap, ok := rawUI.(map[string]any)
	if !ok {
		return &appaudit.UIMeta{}, true
	}
	meta := &appaudit.UIMeta{}
	if rawCSP, ok := uiMap["csp"].(map[string]any); ok {
		meta.CSP = &appaudit.CSPConfig{
			ConnectDomains:  stringSliceValue(rawCSP["connectDomains"]),
			ResourceDomains: stringSliceValue(rawCSP["resourceDomains"]),
			FrameDomains:    stringSliceValue(rawCSP["frameDomains"]),
			BaseURIDomains:  stringSliceValue(rawCSP["baseUriDomains"]),
			ScriptSrc:       stringSliceValue(rawCSP["scriptSrc"]),
		}
	}
	if rawVis, present := uiMap["visibility"]; present {
		meta.Visibility = stringSliceValue(rawVis)
		if meta.Visibility == nil {
			meta.Visibility = []string{}
		}
	}
	if rawPermissions, ok := uiMap["permissions"].(map[string]any); ok {
		meta.Permissions = rawPermissions
	}
	return meta, true
}

func stringSliceValue(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
