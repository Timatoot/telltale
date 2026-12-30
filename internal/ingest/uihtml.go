package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxHTMLFileBytes = 512 << 10
	maxHTMLFiles     = 128
	maxUIScanLines   = 80
	maxUIHelperDepth = 4
	maxUIHelperFiles = 256
	maxUIHTMLRefs    = 4096
)

type ingestUILiteral struct {
	value  string
	line   int
	indent int
}

// collectUIHTMLRefs records candidate repo-relative .html/.htm paths referenced
// in the region of a detected ui:// resource declaration. Candidates are only
// resolved and copied after the walk, when the repository root is still pinned.
func (w *walker) collectUIHTMLRefs(srcRel string, data []byte) {
	if !containsFoldASCII(data, "ui://") {
		return
	}
	literals := scanIngestLiterals(data)
	if len(literals) == 0 {
		return
	}
	lines := splitSourceLines(data)
	uris := make([]ingestUILiteral, 0)
	htmls := make([]ingestUILiteral, 0)
	for _, lit := range literals {
		switch {
		case isIngestUIURI(lit.value):
			uris = append(uris, lit)
		case looksLikeHTMLPath(lit.value):
			htmls = append(htmls, lit)
		}
	}
	if len(uris) == 0 {
		return
	}
	if w.uiFiles == nil {
		w.uiFiles = make(map[string]struct{})
	}
	w.uiFiles[srcRel] = struct{}{}
	regions := make([][2]int, 0, len(uris))
	for _, uri := range uris {
		end := uiRegionEndLine(lines, uri.line, uri.indent)
		regions = append(regions, [2]int{uri.line, end})
	}
	for _, html := range htmls {
		if !uiHTMLLineReferenced(html.line, html.indent, uris, regions) {
			continue
		}
		for _, candidate := range resolveHTMLCandidate(srcRel, html.value) {
			if !w.addHTMLRef(candidate) {
				return
			}
		}
	}
	lang, _ := LanguageForPath(srcRel)
	for _, ref := range ScanUIHTMLPathRefs(srcRel, lang, data) {
		if !ref.Synthesized || ref.Line <= 0 || ref.Line > len(lines) {
			continue
		}
		indent := leadingIndent(lines[ref.Line-1])
		if !uiHTMLLineReferenced(ref.Line, indent, uris, regions) {
			continue
		}
		if !w.addHTMLRef(ref.Path) {
			return
		}
	}
}

func (w *walker) addHTMLRef(candidate string) bool {
	if candidate == "" {
		return true
	}
	if w.htmlRefs == nil {
		w.htmlRefs = make(map[string]struct{})
	}
	if _, exists := w.htmlRefs[candidate]; exists {
		return true
	}
	if len(w.htmlRefs) >= maxUIHTMLRefs {
		return false
	}
	w.htmlRefs[candidate] = struct{}{}
	return true
}

func uiHTMLLineReferenced(line, indent int, uris []ingestUILiteral, regions [][2]int) bool {
	for i, uri := range uris {
		if line == uri.line {
			return true
		}
		if line > uri.line && line <= regions[i][1] {
			return true
		}
		if line < uri.line && uri.line-line <= 4 && indent > 0 {
			return true
		}
	}
	return false
}

func splitSourceLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.Split(text, "\n")
}

func leadingIndent(line string) int {
	indent := 0
	for _, r := range line {
		switch r {
		case ' ':
			indent++
		case '\t':
			indent += 4
		default:
			return indent
		}
	}
	return indent
}

// uiRegionEndLine approximates the handler/decorator region following a ui://
// literal so unrelated top-level HTML path constants are not snapshotted.
func uiRegionEndLine(lines []string, uriLine, baseIndent int) int {
	if uriLine <= 0 || uriLine > len(lines) {
		return uriLine
	}
	// If the ui:// literal sits inside a multi-line decorator or registration
	// call (e.g. `@app.resource(\n    "ui://app/main",\n    meta={...},\n)`),
	// anchor baseIndent and bracket depth on the opening statement line.
	startIdx := uriLine - 1
	depth := 0
	for back := startIdx; back >= 0 && startIdx-back <= 8; back-- {
		raw := lines[back]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if back < startIdx {
			indent := leadingIndent(raw)
			delta := bracketDelta(raw)
			if delta > 0 && indent < baseIndent {
				baseIndent = indent
				depth = 0
				for k := back; k <= startIdx; k++ {
					depth += bracketDelta(lines[k])
				}
				break
			}
			if indent < baseIndent {
				break
			}
		}
	}
	if depth == 0 {
		depth = bracketDelta(lines[startIdx])
	}
	end := uriLine
	seenHandler := false
	for idx := uriLine; idx < len(lines) && idx < uriLine+maxUIScanLines; idx++ {
		raw := lines[idx]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		indent := leadingIndent(raw)
		if depth > 0 {
			depth += bracketDelta(raw)
			end = idx + 1
			continue
		}
		if indent <= baseIndent {
			if strings.HasPrefix(trimmed, "@") {
				break
			}
			if startsHandlerLine(trimmed) && !seenHandler {
				seenHandler = true
				depth += bracketDelta(raw)
				end = idx + 1
				continue
			}
			if startsHandlerLine(trimmed) && seenHandler {
				break
			}
			if isContinuationLine(trimmed) {
				depth += bracketDelta(raw)
				end = idx + 1
				continue
			}
			break
		}
		seenHandler = true
		depth += bracketDelta(raw)
		end = idx + 1
	}
	return end
}

func startsHandlerLine(trimmed string) bool {
	for _, prefix := range []string{
		"def ", "async def ", "class ", "function ", "async function ",
		"export function ", "export async function ", "async (", "function(",
		"async()", "(",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func isContinuationLine(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	switch trimmed[0] {
	case ')', '}', ']', ',', ';', '.':
		return true
	}
	return strings.HasPrefix(trimmed, "})") || strings.HasPrefix(trimmed, ");") ||
		strings.HasPrefix(trimmed, "}, ") || strings.HasPrefix(trimmed, "=>")
}

// bracketDelta counts unquoted paren/brace/bracket nesting changes on one line.
func bracketDelta(line string) int {
	delta := 0
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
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
		case '#', '/':
			if c == '#' || (i+1 < len(line) && line[i+1] == '/') {
				return delta
			}
		case '(', '[', '{':
			delta++
		case ')', ']', '}':
			delta--
		}
	}
	return delta
}

func containsFoldASCII(data []byte, needle string) bool {
	if needle == "" {
		return true
	}
	if len(needle) > len(data) {
		return false
	}
	for i := 0; i+len(needle) <= len(data); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			b := data[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isIngestUIURI(value string) bool {
	return len(value) >= 5 && strings.EqualFold(value[:5], "ui://")
}

// scanIngestLiterals extracts bounded single, double, and backtick string
// literals with line/indent metadata while skipping comments and triple-quoted
// documentation blocks.
func scanIngestLiterals(data []byte) []ingestUILiteral {
	var out []ingestUILiteral
	const maxLiterals = 1024
	line := 1
	lineStart := 0
	for i := 0; i < len(data) && len(out) < maxLiterals; {
		c := data[i]
		if c == '\n' {
			line++
			i++
			lineStart = i
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '/' {
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			i += 2
			for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
				if data[i] == '\n' {
					line++
					lineStart = i + 1
				}
				i++
			}
			if i+1 < len(data) {
				i += 2
			} else {
				i = len(data)
			}
			continue
		}
		if c == '#' {
			i++
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		}
		if c != '\'' && c != '"' && c != '`' {
			i++
			continue
		}
		if i+2 < len(data) && (c == '\'' || c == '"') && data[i+1] == c && data[i+2] == c {
			i += 3
			for i+2 < len(data) && (data[i] != c || data[i+1] != c || data[i+2] != c) {
				if data[i] == '\n' {
					line++
					lineStart = i + 1
				}
				i++
			}
			if i+2 < len(data) {
				i += 3
			} else {
				i = len(data)
			}
			continue
		}
		quote := c
		start := i + 1
		j := start
		var b strings.Builder
		for ; j < len(data) && j-start <= 512; j++ {
			ch := data[j]
			if ch == quote {
				break
			}
			if ch == '\\' && j+1 < len(data) && quote != '`' {
				next := data[j+1]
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
				j++
				continue
			}
			if ch == '\n' && quote != '`' {
				break
			}
			b.WriteByte(ch)
		}
		if j >= len(data) || data[j] != quote {
			if j <= i {
				j = i + 1
			}
			i = j
			continue
		}
		value := strings.TrimSpace(b.String())
		indent := leadingIndent(string(data[lineStart : start-1]))
		out = append(out, ingestUILiteral{value: value, line: line, indent: indent})
		line += strings.Count(string(data[start:j]), "\n")
		i = j + 1
	}
	return out
}

func looksLikeHTMLPath(value string) bool {
	if value == "" || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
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

func resolveHTMLCandidate(srcRel, ref string) []string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.Contains(ref, "\x00") || strings.Contains(ref, "\\") {
		return nil
	}
	if idx := strings.IndexAny(ref, "?#"); idx >= 0 {
		ref = ref[:idx]
	}
	for strings.HasPrefix(ref, "./") {
		ref = ref[2:]
	}
	if ref == "" || strings.HasPrefix(ref, "/") || strings.Contains(ref, "://") {
		return nil
	}
	var candidates []string
	add := func(rel string) {
		cleaned := path.Clean(rel)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return
		}
		lower := strings.ToLower(cleaned)
		if !strings.HasSuffix(lower, ".html") && !strings.HasSuffix(lower, ".htm") {
			return
		}
		if !slices.Contains(candidates, cleaned) {
			candidates = append(candidates, cleaned)
		}
	}
	add(path.Join(path.Dir(srcRel), ref))
	add(ref)
	return candidates
}

// addHTMLFiles copies referenced static HTML files from the pinned repository
// root into the snapshot during snapshot creation. It enforces bounded file
// sizes, a 128-file cap for all static HTML assets, regular-file checks, and
// non-following symlink semantics through os.Root, storing paths strictly in
// s.HTMLFiles (never s.Files) so Opengrep coverage stays scoped to source files.
func (s *Snapshot) addHTMLFiles(ctx context.Context, repo *os.Root, refs []string) ([]string, error) {
	if s == nil || s.root == nil || repo == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(s.HTMLFiles))
	for _, existing := range s.HTMLFiles {
		seen[existing] = true
	}
	seenSkipped := make(map[string]bool, len(s.FilesSkipped))
	for _, skipped := range s.FilesSkipped {
		seenSkipped[skipped.Path] = true
	}
	unique := make(map[string]bool)
	for _, ref := range refs {
		rel := path.Clean(strings.TrimSpace(strings.ReplaceAll(ref, "\\", "/")))
		if !validHTMLRel(rel) || unique[rel] || seen[rel] {
			continue
		}
		unique[rel] = true
	}
	candidates := make([]string, 0, len(unique))
	for rel := range unique {
		candidates = append(candidates, rel)
	}
	slices.Sort(candidates)

	// If a handler references a bare filename (for example Path(...) /
	// "ui" / "view.html" produces only "view.html" at the literal level), resolve
	// it when exactly one matching HTML file exists in the repository. Fall back
	// to a unique repo path suffix for package-rooted importlib.resources forms
	// when the same basename exists under multiple directories.
	var htmlIndex *repoHTMLIndex
	suffixCache := make(map[string]string)
	expanded := make([]string, 0, len(candidates))
	seenCandidates := make(map[string]bool, len(candidates))
	addExpanded := func(rel string) {
		if rel == "" || seenCandidates[rel] || seen[rel] {
			return
		}
		seenCandidates[rel] = true
		expanded = append(expanded, rel)
	}
	for _, rel := range candidates {
		addExpanded(rel)
		_, _, exists, err := readRepoRegularHTMLFile(repo, rel, maxHTMLFileBytes)
		if err != nil {
			return nil, fmt.Errorf("inspect referenced HTML %q: %w", rel, err)
		}
		if exists {
			continue
		}
		if htmlIndex == nil {
			htmlIndex, err = buildRepoHTMLIndex(ctx, repo)
			if err != nil {
				return nil, err
			}
		}
		base := path.Base(rel)
		match := htmlIndex.uniqueByBasename(base)
		if match == "" && rel != base {
			var cached bool
			match, cached = suffixCache[rel]
			if !cached {
				match = htmlIndex.uniqueBySuffix(rel)
				suffixCache[rel] = match
			}
		}
		if match != "" {
			addExpanded(match)
		}
	}
	slices.Sort(expanded)
	candidates = expanded

	var added []string
	for _, rel := range candidates {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		data, reason, exists, err := readRepoRegularHTMLFile(repo, rel, maxHTMLFileBytes)
		if err != nil {
			return added, fmt.Errorf("read referenced HTML %q: %w", rel, err)
		}
		if !exists {
			continue
		}
		if reason == "" && s.htmlFiles >= maxHTMLFiles {
			reason = model.CountCap
		}
		if reason != "" {
			if !seenSkipped[rel] {
				s.FilesSkipped = append(s.FilesSkipped, model.SkippedFile{Path: rel, Reason: reason})
				seenSkipped[rel] = true
			}
			continue
		}
		if err := s.root.MkdirAll(path.Dir(rel), 0o700); err != nil {
			return added, fmt.Errorf("create snapshot HTML directory: %w", err)
		}
		if err := s.root.WriteFile(rel, data, 0o600); err != nil {
			return added, fmt.Errorf("write snapshot HTML file: %w", err)
		}
		s.HTMLFiles = append(s.HTMLFiles, rel)
		s.htmlFiles++
		seen[rel] = true
		added = append(added, rel)
	}
	slices.Sort(s.HTMLFiles)
	slices.Sort(added)
	return added, nil
}

// includeUIHTMLRefs is used during snapshot creation before HTMLFiles is sorted.
func (w *walker) includeUIHTMLRefs(ctx context.Context, repo *os.Root) error {
	if err := w.discoverCrossFileUIHTMLRefs(ctx); err != nil {
		return err
	}
	if len(w.htmlRefs) == 0 {
		return nil
	}
	refs := make([]string, 0, len(w.htmlRefs))
	for rel := range w.htmlRefs {
		refs = append(refs, rel)
	}
	slices.Sort(refs)
	_, err := w.snap.addHTMLFiles(ctx, repo, refs)
	return err
}

// discoverCrossFileUIHTMLRefs walks bounded static imports from ui:// source
// files (including 1 reverse-import hop for files importing ui:// constant
// modules) and collects HTML candidates referenced by reachable helper modules.
func (w *walker) discoverCrossFileUIHTMLRefs(ctx context.Context) error {
	if len(w.uiFiles) == 0 || w.snap == nil || w.snap.Root() == nil {
		return nil
	}
	roots := make([]string, 0, len(w.uiFiles))
	for rel := range w.uiFiles {
		roots = append(roots, rel)
	}
	slices.Sort(roots)
	files := slices.Clone(w.snap.Files)
	slices.Sort(files)
	index := NewUIImportIndex(files, w.snap.TSConfigs)
	type helperItem struct {
		rel   string
		depth int
	}
	queue := make([]helperItem, 0, len(roots))
	visited := make(map[string]bool, len(roots))
	isRoot := make(map[string]bool, len(roots))
	collectedRootHelpers := make(map[string]bool)
	enqueue := func(rel string, depth int) {
		if visited[rel] || len(visited) >= maxUIHelperFiles {
			return
		}
		visited[rel] = true
		queue = append(queue, helperItem{rel: rel, depth: depth})
	}
	collectRootAsHelper := func(rel string) error {
		if !isRoot[rel] || collectedRootHelpers[rel] {
			return nil
		}
		collectedRootHelpers[rel] = true
		lang, ok := LanguageForPath(rel)
		if !ok {
			return nil
		}
		data, err := w.snap.Root().ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read snapshot UI helper %q: %w", rel, err)
		}
		for _, ref := range ScanUIHTMLPathRefs(rel, lang, data) {
			if !w.addHTMLRef(ref.Path) {
				return nil
			}
		}
		return nil
	}
	handleImport := func(imported string, nextDepth int) error {
		if isRoot[imported] {
			return collectRootAsHelper(imported)
		}
		enqueue(imported, nextDepth)
		return nil
	}
	for _, root := range roots {
		isRoot[root] = true
		enqueue(root, 0)
	}

	// Phase 1: expand direct imports from ui://-declaring roots first so
	// reverse-importer seeding cannot crowd them out of the 256-file cap.
	rootCount := len(queue)
	for head := 0; head < rootCount; head++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		item := queue[head]
		lang, ok := LanguageForPath(item.rel)
		if !ok {
			continue
		}
		data, err := w.snap.Root().ReadFile(item.rel)
		if err != nil {
			return fmt.Errorf("read snapshot UI helper %q: %w", item.rel, err)
		}
		for _, imported := range index.ResolveImports(item.rel, lang, data) {
			if err := handleImport(imported, 1); err != nil {
				return err
			}
		}
	}

	// Phase 2: trace 1 reverse-import hop from files declaring ui:// constants.
	for _, rel := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(visited) >= maxUIHelperFiles {
			break
		}
		if visited[rel] {
			continue
		}
		lang, ok := LanguageForPath(rel)
		if !ok {
			continue
		}
		data, err := w.snap.Root().ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read snapshot UI importer %q: %w", rel, err)
		}
		if !bytes.Contains(data, []byte("import")) && !bytes.Contains(data, []byte("require")) && !bytes.Contains(data, []byte("from")) {
			continue
		}
		for _, imp := range index.ResolveImports(rel, lang, data) {
			if _, ok := w.uiFiles[imp]; ok {
				enqueue(rel, 1)
				break
			}
		}
	}

	// Phase 3: collect HTML refs and walk remaining helper hops up to depth 4.
	for head := rootCount; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		item := queue[head]
		lang, ok := LanguageForPath(item.rel)
		if !ok {
			continue
		}
		data, err := w.snap.Root().ReadFile(item.rel)
		if err != nil {
			return fmt.Errorf("read snapshot UI helper %q: %w", item.rel, err)
		}
		refs, imports := index.ScanUIHTMLSource(item.rel, lang, data)
		for _, ref := range refs {
			if !w.addHTMLRef(ref.Path) {
				return nil
			}
		}
		if item.depth >= maxUIHelperDepth {
			continue
		}
		for _, imported := range imports {
			if err := handleImport(imported, item.depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

type repoHTMLIndex struct {
	byBasename map[string][]string
}

func buildRepoHTMLIndex(ctx context.Context, repo *os.Root) (*repoHTMLIndex, error) {
	idx := &repoHTMLIndex{
		byBasename: make(map[string][]string),
	}
	visited := 0
	err := fs.WalkDir(repo.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if name == "." {
				return walkErr
			}
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		visited++
		if visited > 20_000 {
			return fs.SkipAll
		}
		if entry.IsDir() {
			if name == "." {
				return nil
			}
			if isIgnoredHTMLIndexDir(entry.Name()) || entry.Type()&fs.ModeSymlink != 0 {
				return fs.SkipDir
			}
			if info, lerr := repo.Lstat(name); lerr != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		if !looksLikeHTMLPath(name) {
			return nil
		}
		rel := path.Clean(name)
		if !validHTMLRel(rel) {
			return nil
		}
		if info, lerr := repo.Lstat(rel); lerr == nil && info.Mode()&fs.ModeSymlink == 0 && info.Mode().IsRegular() {
			base := path.Base(rel)
			idx.byBasename[base] = append(idx.byBasename[base], rel)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("search repository HTML assets: %w", err)
	}
	return idx, nil
}

func (idx *repoHTMLIndex) uniqueByBasename(base string) string {
	if idx == nil || base == "" || base == "." || base == "/" {
		return ""
	}
	matches := idx.byBasename[base]
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

func (idx *repoHTMLIndex) uniqueBySuffix(suffix string) string {
	if idx == nil {
		return ""
	}
	suffix = path.Clean(suffix)
	if !validHTMLRel(suffix) {
		return ""
	}
	var match string
	for _, candidate := range idx.byBasename[path.Base(suffix)] {
		if candidate == suffix || strings.HasSuffix(candidate, "/"+suffix) {
			if match != "" {
				return ""
			}
			match = candidate
		}
	}
	return match
}

func isIgnoredHTMLIndexDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache",
		"tests", "test", "__tests__", "vendor", "bench", "benchmarks", "eval", "evals",
		"docs", "demos", "public", ".codex", ".claude", ".cursor", ".github", ".vscode", ".idea":
		return true
	default:
		return false
	}
}

func validHTMLRel(rel string) bool {
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "/") ||
		strings.HasPrefix(rel, "../") || strings.ContainsAny(rel, "\x00\\") || strings.Contains(rel, "/../") {
		return false
	}
	lower := strings.ToLower(rel)
	return strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
}

func readRepoRegularHTMLFile(repo *os.Root, rel string, limit int64) ([]byte, model.SkipReason, bool, error) {
	if !validHTMLRel(rel) {
		return nil, "", false, nil
	}
	parts := strings.Split(rel, "/")
	prefix := ""
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, "", false, nil
		}
		if prefix == "" {
			prefix = part
		} else {
			prefix += "/" + part
		}
		info, err := repo.Lstat(prefix)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, "", false, nil
			}
			return nil, "", false, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil, model.Symlink, true, nil
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, model.NonRegular, true, nil
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, model.NonRegular, true, nil
		}
		if info.Size() > limit {
			return nil, model.SizeCap, true, nil
		}
	}
	file, err := repo.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: descriptor-relative path under pinned repository root.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, model.Symlink, true, nil
		}
		return nil, "", false, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, "", false, err
	}
	if !info.Mode().IsRegular() {
		return nil, model.NonRegular, true, nil
	}
	if info.Size() > limit {
		return nil, model.SizeCap, true, nil
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, "", false, err
	}
	if int64(len(data)) > limit {
		return nil, model.SizeCap, true, nil
	}
	return data, "", true, nil
}
