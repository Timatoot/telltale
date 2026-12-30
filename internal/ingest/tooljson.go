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
	maxManifestFileBytes = 512 << 10
	maxManifestFiles     = 32
	maxManifestRefs      = 512
	maxManifestScanFiles = 2048
	maxManifestDepth     = 2
)

// validManifestRel enforces the bounded manifest path contract: repo-relative
// POSIX .json paths without traversal, absolute roots, backslashes, NUL bytes,
// excluded directories, or common non-manifest config files.
func validManifestRel(rel string) bool {
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "/") ||
		strings.ContainsAny(rel, "\x00\\") || strings.Contains(rel, "/../") || strings.HasPrefix(rel, "../") {
		return false
	}
	if !strings.HasSuffix(strings.ToLower(rel), ".json") {
		return false
	}
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		if i < len(parts)-1 && isExcludedManifestDir(part) {
			return false
		}
	}
	switch strings.ToLower(parts[len(parts)-1]) {
	case "package.json", "package-lock.json", "tsconfig.json", "jsconfig.json", "composer.json":
		return false
	}
	return true
}

func isExcludedManifestDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".pytest_cache",
		"tests", "test", "__tests__", "vendor", "bench", "benchmarks", "eval", "evals",
		"docs", "demos", "public", ".codex", ".claude", ".cursor", ".github", ".vscode", ".idea",
		"dist", "build", "out":
		return true
	default:
		return false
	}
}

// resolveManifestCandidate cleans and validates candidates relative to the
// referencing source file. includeRoot also considers repo-root relative
// resolution for bare literals passed to open()/readFileSync().
func resolveManifestCandidate(srcRel, ref string, includeRoot bool) []string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, "\x00\\") || strings.HasPrefix(ref, "/") || strings.Contains(ref, "://") {
		return nil
	}
	var out []string
	add := func(candidate string) {
		if candidate == "" {
			return
		}
		cleaned := path.Clean(candidate)
		if !validManifestRel(cleaned) || slices.Contains(out, cleaned) {
			return
		}
		out = append(out, cleaned)
	}
	dir := path.Dir(srcRel)
	if dir == "." {
		dir = ""
	}
	add(path.Join(dir, ref))
	if includeRoot {
		add(ref)
	}
	return out
}

func manifestScriptIndicatorBytes(data []byte) bool {
	for _, needle := range []string{"ListToolsRequestSchema", "tools/list", "McpServer", "FastMCP", "Server"} {
		if bytes.Contains(data, []byte(needle)) {
			return true
		}
	}
	return false
}

func manifestPythonIndicatorBytes(data []byte) bool {
	for _, needle := range []string{"Server", "FastMCP", "MCPServer", "on_list_tools", "tools/list"} {
		if bytes.Contains(data, []byte(needle)) {
			return true
		}
	}
	return false
}

func manifestTokensIndicator(tokens []uiToken, lang string) bool {
	for _, tok := range tokens {
		switch tok.kind {
		case 'i':
			if tok.text == "Server" || tok.text == "FastMCP" || tok.text == "MCPServer" || tok.text == "on_list_tools" {
				return true
			}
			if lang != model.LangPython && (tok.text == "McpServer" || tok.text == "ListToolsRequestSchema") {
				return true
			}
		case 's':
			if tok.text == "tools/list" {
				return true
			}
		}
	}
	return false
}

func appendUniqueManifestRef(refs *[]string, seen map[string]bool, candidates ...string) bool {
	for _, candidate := range candidates {
		if candidate == "" || seen[candidate] {
			continue
		}
		if len(*refs) >= maxManifestRefs {
			return false
		}
		seen[candidate] = true
		*refs = append(*refs, candidate)
	}
	return true
}

func scanManifestPathRefsFromTokens(srcRel string, lang string, tokens []uiToken) []string {
	if len(tokens) == 0 {
		return nil
	}
	var refs []string
	seen := make(map[string]bool)
	if lang == model.LangPython {
		scanPythonManifestRefs(srcRel, tokens, &refs, seen)
	} else {
		scanScriptManifestRefs(srcRel, tokens, &refs, seen)
	}
	slices.Sort(refs)
	return refs
}

func scanScriptManifestRefs(srcRel string, tokens []uiToken, refs *[]string, seen map[string]bool) {
	addLiteral := func(literal string, line int, includeRoot bool) {
		if !strings.HasSuffix(strings.ToLower(literal), ".json") {
			return
		}
		appendUniqueManifestRef(refs, seen, resolveManifestCandidate(srcRel, literal, includeRoot)...)
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		// Static ESM imports and CommonJS require().
		if tok.kind == 'i' && tok.text == "from" {
			if i+1 < len(tokens) && tokens[i+1].kind == 's' {
				lit := tokens[i+1].text
				if strings.HasPrefix(lit, "./") || strings.HasPrefix(lit, "../") {
					addLiteral(lit, tokens[i+1].line, false)
				}
			}
			continue
		}
		if tok.kind == 'i' && tok.text == "require" && i+2 < len(tokens) && uiPunct(tokens[i+1], "(") && tokens[i+2].kind == 's' {
			lit := tokens[i+2].text
			if strings.HasSuffix(strings.ToLower(lit), ".json") {
				addLiteral(lit, tokens[i+2].line, !strings.HasPrefix(lit, "./") && !strings.HasPrefix(lit, "../"))
			}
			continue
		}
		if tok.kind == 'i' && tok.text == "import" && i+1 < len(tokens) && tokens[i+1].kind == 's' {
			lit := tokens[i+1].text
			if strings.HasPrefix(lit, "./") || strings.HasPrefix(lit, "../") {
				addLiteral(lit, tokens[i+1].line, false)
			}
			continue
		}
		// readFile / readFileSync / fs.promises.readFile calls.
		if tok.kind != 'i' || (tok.text != "readFileSync" && tok.text != "readFile") {
			continue
		}
		if i+1 >= len(tokens) || !uiPunct(tokens[i+1], "(") {
			continue
		}
		close := matchingUIToken(tokens, i+1, "(", ")")
		if close < 0 {
			continue
		}
		args := splitUIArgs(tokens, i+1, close)
		if len(args) == 0 {
			continue
		}
		scanScriptReadPath(srcRel, args[0], addLiteral, refs, seen)
	}
}

func scanScriptReadPath(srcRel string, arg []uiToken, addLiteral func(string, int, bool), refs *[]string, seen map[string]bool) {
	if len(arg) == 0 {
		return
	}
	// Direct string argument.
	if len(arg) == 1 && arg[0].kind == 's' {
		lit := arg[0].text
		if strings.HasSuffix(strings.ToLower(lit), ".json") {
			addLiteral(lit, arg[0].line, !strings.HasPrefix(lit, "./") && !strings.HasPrefix(lit, "../"))
		}
		return
	}
	for i := 0; i < len(arg); i++ {
		if arg[i].kind != 'i' {
			continue
		}
		switch arg[i].text {
		case "URL":
			if i+1 < len(arg) && uiPunct(arg[i+1], "(") {
				close := matchingUIToken(arg, i+1, "(", ")")
				if close > i+1 {
					args := splitUIArgs(arg, i+1, close)
					if len(args) >= 1 && len(args[0]) == 1 && args[0][0].kind == 's' {
						addLiteral(args[0][0].text, args[0][0].line, false)
						return
					}
				}
			}
		case "join", "resolve":
			if i+1 >= len(arg) || !uiPunct(arg[i+1], "(") {
				continue
			}
			close := matchingUIToken(arg, i+1, "(", ")")
			if close < 0 {
				continue
			}
			var parts []string
			anchored := false
			for _, sub := range splitUIArgs(arg, i+1, close) {
				for _, tok := range sub {
					if tok.kind == 's' {
						parts = append(parts, tok.text)
					}
					if tok.kind == 'i' && (tok.text == "__dirname" || tok.text == "meta") {
						anchored = true
					}
				}
			}
			if len(parts) == 0 {
				continue
			}
			joined := path.Join(parts...)
			if !strings.HasSuffix(strings.ToLower(joined), ".json") {
				continue
			}
			appendUniqueManifestRef(refs, seen, resolveManifestCandidate(srcRel, joined, !anchored)...)
		}
	}
}

func scanPythonManifestRefs(srcRel string, tokens []uiToken, refs *[]string, seen map[string]bool) {
	addLiteral := func(literal string, includeRoot bool) {
		if !strings.HasSuffix(strings.ToLower(literal), ".json") {
			return
		}
		appendUniqueManifestRef(refs, seen, resolveManifestCandidate(srcRel, literal, includeRoot)...)
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind != 'i' {
			continue
		}
		switch tok.text {
		case "open":
			if i > 0 && uiPunct(tokens[i-1], ".") {
				continue
			}
			if i+1 >= len(tokens) || !uiPunct(tokens[i+1], "(") {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			if len(args) == 0 {
				continue
			}
			if value, ok := uiSingleStringArg(args[0]); ok {
				addLiteral(value, true)
			}
		case "Path":
			if i > 0 && uiPunct(tokens[i-1], ".") {
				if i < 2 || tokens[i-2].kind != 'i' || tokens[i-2].text != "pathlib" {
					continue
				}
			}
			if i+1 >= len(tokens) || !uiPunct(tokens[i+1], "(") {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			anchoredToFile := false
			directPath := false
			rel := ""
			segments := 0
			invalid := false
			for _, arg := range args {
				for _, t := range arg {
					if uiIdent(t, "__file__") {
						anchoredToFile = true
						continue
					}
					if t.kind == 's' {
						if strings.HasPrefix(t.text, "/") || strings.HasPrefix(t.text, "\\") {
							invalid = true
							break
						}
						rel = path.Join(rel, t.text)
						segments++
					}
				}
				if invalid {
					break
				}
			}
			if invalid {
				continue
			}
			if anchoredToFile {
				rel = srcRel
			}
			j := close + 1
			for j < len(tokens) && !invalid {
				if uiPunct(tokens[j], ".") && j+1 < len(tokens) && tokens[j+1].kind == 'i' {
					method := tokens[j+1].text
					switch method {
					case "parent":
						rel = path.Dir(rel)
						if rel == "." {
							rel = ""
						}
						j += 2
						continue
					case "resolve", "absolute":
						if j+2 < len(tokens) && uiPunct(tokens[j+2], "(") {
							mc := matchingUIToken(tokens, j+2, "(", ")")
							if mc < 0 {
								break
							}
							j = mc + 1
							continue
						}
					case "with_name":
						if j+2 < len(tokens) && uiPunct(tokens[j+2], "(") {
							mc := matchingUIToken(tokens, j+2, "(", ")")
							if mc < 0 {
								break
							}
							margs := splitUIArgs(tokens, j+2, mc)
							if len(margs) != 1 {
								invalid = true
								break
							}
							name, ok := uiSingleStringArg(margs[0])
							if !ok || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
								invalid = true
								break
							}
							if anchoredToFile && rel == srcRel {
								rel = path.Dir(srcRel)
								if rel == "." {
									rel = ""
								}
							}
							rel = path.Join(rel, name)
							segments++
							anchoredToFile = false
							directPath = true
							j = mc + 1
							continue
						}
					case "joinpath":
						if j+2 < len(tokens) && uiPunct(tokens[j+2], "(") {
							mc := matchingUIToken(tokens, j+2, "(", ")")
							if mc < 0 {
								break
							}
							added := false
							for _, arg := range splitUIArgs(tokens, j+2, mc) {
								for _, t := range arg {
									if t.kind != 's' {
										continue
									}
									if strings.HasPrefix(t.text, "/") || strings.HasPrefix(t.text, "\\") {
										invalid = true
										break
									}
									rel = path.Join(rel, t.text)
									segments++
									added = true
								}
								if invalid {
									break
								}
							}
							if invalid || !added {
								break
							}
							j = mc + 1
							continue
						}
					}
					break
				}
				if uiPunct(tokens[j], "/") && j+1 < len(tokens) && tokens[j+1].kind == 's' {
					if strings.HasPrefix(tokens[j+1].text, "/") || strings.HasPrefix(tokens[j+1].text, "\\") {
						invalid = true
						break
					}
					rel = path.Join(rel, tokens[j+1].text)
					segments++
					j += 2
					continue
				}
				break
			}
			if invalid || segments == 0 || !strings.HasSuffix(strings.ToLower(rel), ".json") {
				continue
			}
			if anchoredToFile || directPath {
				appendUniqueManifestRef(refs, seen, resolveManifestCandidate("", path.Clean(rel), false)...)
			} else {
				appendUniqueManifestRef(refs, seen, resolveManifestCandidate(srcRel, rel, true)...)
			}
		case "files":
			if !importlibFilesCall(tokens, i) || i+1 >= len(tokens) || !uiPunct(tokens[i+1], "(") {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			base := path.Dir(srcRel)
			if base == "." {
				base = ""
			}
			args := splitUIArgs(tokens, i+1, close)
			if len(args) > 0 {
				if value, ok := uiSingleStringArg(args[0]); ok {
					base = pythonPackagePath(value)
				}
			}
			segments, _ := parseUIJoinChain(tokens, close+1)
			if len(segments) == 0 {
				continue
			}
			parts := append([]string{}, segments...)
			if base != "" {
				parts = append([]string{base}, segments...)
			}
			joined := path.Join(parts...)
			if strings.HasSuffix(strings.ToLower(joined), ".json") {
				appendUniqueManifestRef(refs, seen, resolveManifestCandidate("", joined, false)...)
			}
		}
	}
}

func (w *walker) collectManifestRefs(ctx context.Context) ([]string, error) {
	if w.snap == nil || w.snap.Root() == nil {
		return nil, nil
	}
	files := slices.Clone(w.snap.Files)
	slices.Sort(files)
	if len(files) == 0 {
		return nil, nil
	}
	refsMap := make(map[string]bool)
	var refs []string
	addRefs := func(srcRel string, found []string) bool {
		for _, ref := range found {
			if ref == "" || refsMap[ref] {
				continue
			}
			if len(refs) >= maxManifestRefs {
				return false
			}
			refsMap[ref] = true
			refs = append(refs, ref)
		}
		return true
	}
	// Python helper modules referenced by MCP-indicator modules (and importing
	// modules up to depth 2) may hold the static tools.json path.
	pythonFiles := make([]string, 0)
	importsByFile := make(map[string][]string)
	indicatorByFile := make(map[string]bool)
	scannedPython := 0
	for _, rel := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lang, ok := LanguageForPath(rel)
		if !ok || lang != model.LangPython {
			continue
		}
		if scannedPython >= maxManifestScanFiles {
			break
		}
		data, err := w.snap.Root().ReadFile(rel)
		if err != nil {
			continue
		}
		if len(data) == 0 || (!manifestPythonIndicatorBytes(data) && !bytes.Contains(data, []byte("import")) && !bytes.Contains(data, []byte("from ")) && !bytes.Contains(data, []byte(".json"))) {
			continue
		}
		scannedPython++
		pythonFiles = append(pythonFiles, rel)
		tokens := scanUISourceTokens(data, lang)
		indicatorByFile[rel] = manifestTokensIndicator(tokens, lang)
		idx := NewUIImportIndex(files, w.snap.TSConfigs)
		importsByFile[rel] = idx.resolveImportsFromTokens(rel, lang, tokens)
	}
	eligiblePython := make(map[string]bool)
	reverse := make(map[string][]string, len(importsByFile))
	for rel, imps := range importsByFile {
		for _, imp := range imps {
			reverse[imp] = append(reverse[imp], rel)
		}
	}
	type queueItem struct {
		rel   string
		depth int
	}
	enqueue := func(q *[]queueItem, seen map[string]bool, rel string, depth int) {
		if rel == "" || seen[rel] || depth > maxManifestDepth || len(seen) >= maxManifestScanFiles {
			return
		}
		seen[rel] = true
		*q = append(*q, queueItem{rel: rel, depth: depth})
	}
	seen := make(map[string]bool)
	var queue []queueItem
	for _, rel := range pythonFiles {
		if indicatorByFile[rel] {
			eligiblePython[rel] = true
		}
	}
	for _, rel := range pythonFiles {
		if !indicatorByFile[rel] {
			continue
		}
		enqueue(&queue, seen, rel, 0)
	}
	for head := 0; head < len(queue); head++ {
		item := queue[head]
		if item.depth >= maxManifestDepth {
			continue
		}
		for _, imp := range importsByFile[item.rel] {
			enqueue(&queue, seen, imp, item.depth+1)
		}
		for _, importer := range reverse[item.rel] {
			if indicatorByFile[importer] {
				enqueue(&queue, seen, item.rel, item.depth+1)
			}
		}
	}
	for rel := range seen {
		eligiblePython[rel] = true
	}
	// Also mark direct imported helper modules within depth 2 via explicit walk.
	for _, rel := range pythonFiles {
		if !eligiblePython[rel] || indicatorByFile[rel] {
			continue
		}
		for _, importer := range reverse[rel] {
			if indicatorByFile[importer] {
				eligiblePython[rel] = true
				break
			}
			for _, second := range reverse[importer] {
				if indicatorByFile[second] {
					eligiblePython[rel] = true
					break
				}
			}
		}
	}
	for _, rel := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lang, ok := LanguageForPath(rel)
		if !ok {
			continue
		}
		if lang == model.LangPython && !eligiblePython[rel] {
			continue
		}
		data, err := w.snap.Root().ReadFile(rel)
		if err != nil {
			continue
		}
		if lang != model.LangPython && !manifestScriptIndicatorBytes(data) {
			continue
		}
		if lang == model.LangPython && !manifestPythonIndicatorBytes(data) && !bytes.Contains(data, []byte(".json")) {
			continue
		}
		found := scanManifestPathRefsFromTokens(rel, lang, scanUISourceTokens(data, lang))
		if !addRefs(rel, found) {
			break
		}
	}
	slices.Sort(refs)
	return refs, nil
}

func (w *walker) includeManifestRefs(ctx context.Context, repo *os.Root) error {
	refs, err := w.collectManifestRefs(ctx)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		return nil
	}
	_, err = w.snap.addManifestFiles(ctx, repo, refs)
	return err
}

// addManifestFiles copies explicitly referenced static .json manifests from
// the pinned repository root into the snapshot. It enforces bounded sizes and
// file counts, per-segment Lstat checks, non-following opens, and stores paths
// strictly in s.ManifestFiles (never s.Files) so Opengrep never sees them.
func (s *Snapshot) addManifestFiles(ctx context.Context, repo *os.Root, refs []string) ([]string, error) {
	if s == nil || s.root == nil || repo == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(s.ManifestFiles))
	for _, existing := range s.ManifestFiles {
		seen[existing] = true
	}
	seenSkipped := make(map[string]bool, len(s.FilesSkipped))
	for _, skipped := range s.FilesSkipped {
		seenSkipped[skipped.Path] = true
	}
	unique := make(map[string]bool, len(refs))
	candidates := make([]string, 0, len(refs))
	for _, ref := range refs {
		rel := path.Clean(strings.TrimSpace(ref))
		if !validManifestRel(rel) || unique[rel] || seen[rel] {
			continue
		}
		unique[rel] = true
		candidates = append(candidates, rel)
	}
	slices.Sort(candidates)
	var added []string
	for _, rel := range candidates {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		data, reason, exists, err := readRepoRegularManifestFile(repo, rel, maxManifestFileBytes)
		if err != nil {
			return added, fmt.Errorf("read referenced manifest %q: %w", rel, err)
		}
		if !exists {
			continue
		}
		if reason == "" && s.manifestFiles >= maxManifestFiles {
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
			return added, fmt.Errorf("create snapshot manifest directory: %w", err)
		}
		if err := s.root.WriteFile(rel, data, 0o600); err != nil {
			return added, fmt.Errorf("write snapshot manifest file: %w", err)
		}
		s.ManifestFiles = append(s.ManifestFiles, rel)
		s.manifestFiles++
		seen[rel] = true
		added = append(added, rel)
	}
	slices.Sort(s.ManifestFiles)
	slices.Sort(added)
	return added, nil
}

func readRepoRegularManifestFile(repo *os.Root, rel string, limit int64) ([]byte, model.SkipReason, bool, error) {
	if !validManifestRel(rel) {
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
