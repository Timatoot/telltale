package ingest

import (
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
	addHTMLRef := func(candidate string) {
		if w.htmlRefs == nil {
			w.htmlRefs = make(map[string]struct{})
		}
		w.htmlRefs[candidate] = struct{}{}
	}
	for _, html := range htmls {
		if !uiHTMLLineReferenced(html.line, html.indent, uris, regions) {
			continue
		}
		for _, candidate := range resolveHTMLCandidate(srcRel, html.value) {
			addHTMLRef(candidate)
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
		addHTMLRef(ref.Path)
	}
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
	basenameCache := make(map[string]string)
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
		base := path.Base(rel)
		match, cached := basenameCache[base]
		if !cached {
			var findErr error
			match, findErr = findUniqueRepoHTMLByBasename(ctx, repo, base)
			if findErr != nil {
				return nil, findErr
			}
			basenameCache[base] = match
		}
		if match == "" && rel != base {
			match, cached = suffixCache[rel]
			if !cached {
				var findErr error
				match, findErr = findUniqueRepoHTMLBySuffix(ctx, repo, rel)
				if findErr != nil {
					return nil, findErr
				}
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
// files and collects HTML candidates referenced by reachable helper modules.
func (w *walker) discoverCrossFileUIHTMLRefs(ctx context.Context) error {
	if len(w.uiFiles) == 0 || w.snap == nil || w.snap.Root() == nil {
		return nil
	}
	roots := make([]string, 0, len(w.uiFiles))
	for rel := range w.uiFiles {
		roots = append(roots, rel)
	}
	slices.Sort(roots)
	index := NewUIImportIndex(w.snap.Files, w.snap.TSConfigs)
	type helperItem struct {
		rel   string
		depth int
	}
	queue := make([]helperItem, 0, len(roots))
	visited := make(map[string]bool, len(roots))
	for _, root := range roots {
		if !visited[root] && len(visited) < maxUIHelperFiles {
			visited[root] = true
			queue = append(queue, helperItem{rel: root})
		}
	}
	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		item := queue[head]
		data, err := w.snap.Root().ReadFile(item.rel)
		if err != nil {
			return fmt.Errorf("read snapshot UI helper %q: %w", item.rel, err)
		}
		lang, ok := LanguageForPath(item.rel)
		if !ok {
			continue
		}
		refs, imports := index.ScanUIHTMLSource(item.rel, lang, data)
		if item.depth > 0 {
			for _, ref := range refs {
				if w.htmlRefs == nil {
					w.htmlRefs = make(map[string]struct{})
				}
				w.htmlRefs[ref.Path] = struct{}{}
			}
		}
		if item.depth >= maxUIHelperDepth {
			continue
		}
		for _, imported := range imports {
			if visited[imported] || len(visited) >= maxUIHelperFiles {
				continue
			}
			visited[imported] = true
			queue = append(queue, helperItem{rel: imported, depth: item.depth + 1})
		}
	}
	return nil
}

func findUniqueRepoHTMLByBasename(ctx context.Context, repo *os.Root, base string) (string, error) {
	if base == "" || base == "." || base == "/" {
		return "", nil
	}
	return findUniqueRepoHTML(ctx, repo, func(name string, entry fs.DirEntry) bool {
		return entry.Name() == base
	})
}

func findUniqueRepoHTMLBySuffix(ctx context.Context, repo *os.Root, suffix string) (string, error) {
	suffix = path.Clean(suffix)
	if !validHTMLRel(suffix) {
		return "", nil
	}
	return findUniqueRepoHTML(ctx, repo, func(name string, _ fs.DirEntry) bool {
		return name == suffix || strings.HasSuffix(name, "/"+suffix)
	})
}

func findUniqueRepoHTML(ctx context.Context, repo *os.Root, match func(name string, entry fs.DirEntry) bool) (string, error) {
	var matches []string
	visited := 0
	err := fs.WalkDir(repo.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		visited++
		if visited > 20_000 {
			return fs.SkipAll
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox":
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		if looksLikeHTMLPath(name) && match(name, entry) {
			matches = append(matches, name)
			if len(matches) > 1 {
				return fs.SkipAll
			}
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("search repository HTML assets: %w", err)
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	return "", nil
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
