package ingest

import (
	"path"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxUIScanTokens    = 100_000
	maxUITokenBytes    = 1024
	maxUIImportResults = 128
	maxUIHTMLPathRefs  = 512
)

type uiToken struct {
	kind byte // 'i' identifier, 's' string literal, 'p' punctuation, 'n' number
	text string
	line int
}

// UIHTMLPathRef is one bounded repo-relative HTML candidate extracted from a
// source file. Synthesized candidates come from static path APIs such as
// importlib.resources.files(...).joinpath(...) or path.join(...).
type UIHTMLPathRef struct {
	Path        string
	Line        int
	Synthesized bool
}

// ScanUIHTMLPathRefs extracts bounded repo-relative .html/.htm candidates from
// source bytes without parsing or executing target code.
func ScanUIHTMLPathRefs(srcRel, lang string, data []byte) []UIHTMLPathRef {
	return scanUIHTMLPathRefsFromTokens(srcRel, scanUISourceTokens(data, lang))
}

func scanUIHTMLPathRefsFromTokens(srcRel string, tokens []uiToken) []UIHTMLPathRef {
	if len(tokens) == 0 {
		return nil
	}
	type refKey struct {
		path string
		line int
	}
	seen := make(map[refKey]bool)
	refs := make([]UIHTMLPathRef, 0, 8)
	add := func(candidate string, line int, synthesized bool) bool {
		cleaned := path.Clean(strings.TrimSpace(candidate))
		if !validHTMLRel(cleaned) || !looksLikeHTMLPath(cleaned) {
			return true
		}
		key := refKey{cleaned, line}
		if seen[key] {
			if synthesized {
				for i := range refs {
					if refs[i].Path == cleaned && refs[i].Line == line && !refs[i].Synthesized {
						refs[i].Synthesized = true
						break
					}
				}
			}
			return true
		}
		if len(refs) >= maxUIHTMLPathRefs {
			return false
		}
		seen[key] = true
		refs = append(refs, UIHTMLPathRef{Path: cleaned, Line: line, Synthesized: synthesized})
		return true
	}

	for _, tok := range tokens {
		if tok.kind != 's' || !looksLikeHTMLPath(tok.text) {
			continue
		}
		for _, candidate := range resolveHTMLCandidate(srcRel, tok.text) {
			if !add(candidate, tok.line, false) {
				goto done
			}
		}
	}
	for i := 0; i < len(tokens) && len(refs) < maxUIHTMLPathRefs; i++ {
		if tokens[i].kind != 'i' || i+1 >= len(tokens) || !uiPunct(tokens[i+1], "(") {
			continue
		}
		switch tokens[i].text {
		case "files":
			if !importlibFilesCall(tokens, i) {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			base := path.Dir(srcRel)
			if base == "." {
				base = ""
			}
			if len(args) > 0 {
				if value, ok := uiSingleStringArg(args[0]); ok {
					base = pythonPackagePath(value)
				} else if name, ok := uiSingleIdentArg(args[0]); ok && name != "__package__" && name != "__name__" {
					base = path.Dir(srcRel)
					if base == "." {
						base = ""
					}
				}
			}
			segments, lastLine := parseUIJoinChain(tokens, close+1)
			if len(segments) > 0 {
				parts := make([]string, 0, len(segments)+1)
				if base != "" {
					parts = append(parts, base)
				}
				parts = append(parts, segments...)
				if !add(path.Join(parts...), lastLine, true) {
					goto done
				}
			}
		case "read_text", "read_binary", "open_text", "open_binary", "get_data", "path":
			if tokens[i].text == "path" && !importlibFilesCall(tokens, i) {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			if len(args) < 2 {
				continue
			}
			base := ""
			if pkg, ok := uiSingleStringArg(args[0]); ok {
				base = pythonPackagePath(pkg)
			} else if name, ok := uiSingleIdentArg(args[0]); ok && (name == "__package__" || name == "__name__") {
				base = path.Dir(srcRel)
				if base == "." {
					base = ""
				}
			} else {
				continue
			}
			resource, ok := uiSingleStringArg(args[1])
			if !ok || !looksLikeHTMLPath(resource) {
				continue
			}
			line := args[1][0].line
			if base == "" {
				base = resource
			} else {
				base = path.Join(base, resource)
			}
			if !add(base, line, true) {
				goto done
			}
		case "join", "resolve":
			if !uiPathJoinCall(tokens, i) {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			var parts []string
			lastLine := tokens[i].line
			for _, arg := range args {
				for _, tok := range arg {
					if tok.kind == 's' {
						parts = append(parts, tok.text)
						lastLine = tok.line
					}
				}
			}
			if len(parts) == 0 {
				continue
			}
			joined := path.Join(parts...)
			if !looksLikeHTMLPath(joined) {
				continue
			}
			for _, candidate := range resolveHTMLCandidate(srcRel, joined) {
				if !add(candidate, lastLine, true) {
					goto done
				}
			}
		case "Path":
			if !pythonPathCall(tokens, i) {
				continue
			}
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close < 0 {
				continue
			}
			args := splitUIArgs(tokens, i+1, close)
			rel := ""
			anchoredToFile := false
			segments := 0
			lastLine := tokens[i].line
			hasFileToken := false
			hasDirnameCall := false
			for _, arg := range args {
				for k, tok := range arg {
					if uiIdent(tok, "__file__") {
						hasFileToken = true
						if k >= 2 && uiIdent(arg[k-2], "dirname") && uiPunct(arg[k-1], "(") {
							hasDirnameCall = true
						}
					}
				}
			}
			invalidSeg := false
			if hasFileToken {
				anchoredToFile = true
				rel = path.Clean(srcRel)
				if hasDirnameCall {
					rel = path.Dir(rel)
					if rel == "." {
						rel = ""
					}
				}
			} else {
				var parts []string
				for _, arg := range args {
					for _, tok := range arg {
						if tok.kind == 's' {
							if strings.HasPrefix(tok.text, "/") || strings.HasPrefix(tok.text, "\\") {
								invalidSeg = true
								break
							}
							parts = append(parts, tok.text)
							lastLine = tok.line
							segments++
						}
					}
					if invalidSeg {
						break
					}
				}
				if invalidSeg {
					continue
				}
				if len(parts) > 0 {
					rel = path.Join(parts...)
				}
			}
			j := close + 1
			for j < len(tokens) {
				if uiPunct(tokens[j], ".") && j+1 < len(tokens) && tokens[j+1].kind == 'i' {
					method := tokens[j+1].text
					if method == "parent" {
						if rel == "" || rel == "." {
							rel = ""
						} else {
							rel = path.Dir(rel)
							if rel == "." {
								rel = ""
							}
						}
						j += 2
						continue
					}
					if (method == "resolve" || method == "absolute") && j+2 < len(tokens) && uiPunct(tokens[j+2], "(") {
						methodClose := matchingUIToken(tokens, j+2, "(", ")")
						if methodClose < 0 {
							break
						}
						j = methodClose + 1
						continue
					}
					if method == "joinpath" && j+2 < len(tokens) && uiPunct(tokens[j+2], "(") {
						methodClose := matchingUIToken(tokens, j+2, "(", ")")
						if methodClose < 0 {
							break
						}
						methodArgs := splitUIArgs(tokens, j+2, methodClose)
						added := false
						for _, arg := range methodArgs {
							for _, tok := range arg {
								if tok.kind == 's' {
									if strings.HasPrefix(tok.text, "/") || strings.HasPrefix(tok.text, "\\") {
										invalidSeg = true
										break
									}
									rel = path.Join(rel, tok.text)
									lastLine = tok.line
									segments++
									added = true
								}
							}
							if invalidSeg {
								break
							}
						}
						if invalidSeg || !added {
							break
						}
						j = methodClose + 1
						continue
					}
					break
				}
				if uiPunct(tokens[j], "/") && j+1 < len(tokens) && tokens[j+1].kind == 's' {
					if strings.HasPrefix(tokens[j+1].text, "/") || strings.HasPrefix(tokens[j+1].text, "\\") {
						invalidSeg = true
						break
					}
					rel = path.Join(rel, tokens[j+1].text)
					lastLine = tokens[j+1].line
					segments++
					j += 2
					continue
				}
				break
			}
			if !invalidSeg && segments > 0 && looksLikeHTMLPath(rel) {
				if anchoredToFile {
					if validHTMLRel(rel) && !add(rel, lastLine, true) {
						goto done
					}
				} else {
					for _, candidate := range resolveHTMLCandidate(srcRel, rel) {
						if !add(candidate, lastLine, true) {
							goto done
						}
					}
				}
			}
		}
	}
done:
	slices.SortFunc(refs, func(a, b UIHTMLPathRef) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		if a.Synthesized == b.Synthesized {
			return 0
		}
		if a.Synthesized {
			return 1
		}
		return -1
	})
	return refs
}

func importlibFilesCall(tokens []uiToken, i int) bool {
	if i > 0 && uiPunct(tokens[i-1], ".") {
		if i < 2 {
			return false
		}
		if tokens[i-2].kind != 'i' || (tokens[i-2].text != "resources" &&
			tokens[i-2].text != "importlib" && tokens[i-2].text != "importlib_resources") {
			return false
		}
	}
	return true
}

func uiPathJoinCall(tokens []uiToken, i int) bool {
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		if tokens[j].kind == 'i' && (tokens[j].text == "path" || tokens[j].text == "posixpath" || tokens[j].text == "os") {
			return true
		}
	}
	qualified := i > 0 && uiPunct(tokens[i-1], ".")
	// Bare join(__dirname, ...) or resolve(import.meta.dirname, ...) is common
	// after named imports from node:path.
	open := i + 1
	if open >= len(tokens) || !uiPunct(tokens[open], "(") {
		return false
	}
	close := matchingUIToken(tokens, open, "(", ")")
	if close < 0 {
		close = len(tokens)
	}
	for j := open + 1; j < close && j < open+64; j++ {
		if tokens[j].kind != 'i' {
			continue
		}
		if tokens[j].text == "__dirname" || tokens[j].text == "__file__" {
			return true
		}
		if tokens[j].text == "import" && j+2 < close && uiPunct(tokens[j+1], ".") && uiIdent(tokens[j+2], "meta") {
			return true
		}
	}
	return !qualified
}

func pythonPathCall(tokens []uiToken, i int) bool {
	if i > 0 && uiPunct(tokens[i-1], ".") {
		return i >= 2 && tokens[i-2].kind == 'i' && tokens[i-2].text == "pathlib"
	}
	return true
}

func matchingUIToken(tokens []uiToken, open int, left, right string) int {
	if open < 0 || open >= len(tokens) || !uiPunct(tokens[open], left) {
		return -1
	}
	depth := 0
	for i := open; i < len(tokens); i++ {
		if tokens[i].kind != 'p' {
			continue
		}
		switch tokens[i].text {
		case left:
			depth++
		case right:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitUIArgs(tokens []uiToken, open, close int) [][]uiToken {
	if close <= open+1 {
		return nil
	}
	var args [][]uiToken
	start := open + 1
	depth := 0
	for i := open + 1; i < close; i++ {
		tok := tokens[i]
		if tok.kind != 'p' {
			continue
		}
		switch tok.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth != 0 {
				continue
			}
			if i > start {
				args = append(args, tokens[start:i])
			}
			start = i + 1
		}
	}
	if start < close {
		args = append(args, tokens[start:close])
	}
	return args
}

func uiSingleStringArg(arg []uiToken) (string, bool) {
	if len(arg) != 1 || arg[0].kind != 's' {
		return "", false
	}
	return arg[0].text, true
}

func uiSingleIdentArg(arg []uiToken) (string, bool) {
	if len(arg) != 1 || arg[0].kind != 'i' {
		return "", false
	}
	return arg[0].text, true
}

func parseUIJoinChain(tokens []uiToken, idx int) ([]string, int) {
	var segments []string
	lastLine := 0
	for idx < len(tokens) {
		if uiPunct(tokens[idx], ".") && idx+2 < len(tokens) && uiIdent(tokens[idx+1], "joinpath") && uiPunct(tokens[idx+2], "(") {
			close := matchingUIToken(tokens, idx+2, "(", ")")
			if close < 0 {
				break
			}
			added := false
			for _, arg := range splitUIArgs(tokens, idx+2, close) {
				for _, tok := range arg {
					if tok.kind != 's' {
						continue
					}
					if seg := strings.TrimSpace(tok.text); seg != "" && seg != "." {
						segments = append(segments, seg)
						lastLine = tok.line
						added = true
					}
				}
			}
			if !added {
				break
			}
			idx = close + 1
			continue
		}
		if uiPunct(tokens[idx], "/") && idx+1 < len(tokens) && tokens[idx+1].kind == 's' {
			if seg := strings.TrimSpace(tokens[idx+1].text); seg != "" && seg != "." {
				segments = append(segments, seg)
				lastLine = tokens[idx+1].line
				idx += 2
				continue
			}
		}
		break
	}
	return segments, lastLine
}

func pythonPackagePath(pkg string) string {
	pkg = strings.TrimSpace(strings.TrimLeft(pkg, "."))
	if pkg == "" || strings.ContainsAny(pkg, "\\\x00") {
		return ""
	}
	pkg = strings.ReplaceAll(pkg, ".", "/")
	cleaned := path.Clean(pkg)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

func uiPunct(tok uiToken, value string) bool {
	return tok.kind == 'p' && tok.text == value
}

func uiIdent(tok uiToken, value string) bool {
	return tok.kind == 'i' && tok.text == value
}

func scanUISourceTokens(data []byte, lang string) []uiToken {
	python := lang == model.LangPython
	tokens := make([]uiToken, 0, 256)
	line := 1
	for i := 0; i < len(data) && len(tokens) < maxUIScanTokens; {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(data) && data[i+1] == '\n':
			line++
			i += 2
		case python && c == '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case !python && c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case !python && c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
				if data[i] == '\n' {
					line++
				}
				i++
			}
			if i+1 < len(data) {
				i += 2
			} else {
				i = len(data)
			}
		case c == '\'' || c == '"' || c == '`':
			if python && (c == '\'' || c == '"') && i+2 < len(data) && data[i+1] == c && data[i+2] == c {
				i += 3
				closed := false
				for i+2 < len(data) {
					if data[i] == '\n' {
						line++
					}
					if data[i] == c && data[i+1] == c && data[i+2] == c {
						i += 3
						closed = true
						break
					}
					i++
				}
				if !closed {
					i = len(data)
				}
				continue
			}
			quote := c
			startLine := line
			j := i + 1
			var b strings.Builder
			overflow := false
			closed := false
			for j < len(data) {
				ch := data[j]
				if ch == quote {
					closed = true
					j++
					break
				}
				if ch == '\\' && j+1 < len(data) {
					next := data[j+1]
					if next == '\n' {
						line++
						j += 2
						continue
					}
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
					j += 2
					continue
				}
				if ch == '\n' {
					line++
					if quote != '`' {
						j++
						break
					}
				}
				if b.Len() > maxUITokenBytes {
					overflow = true
				} else {
					b.WriteByte(ch)
				}
				j++
			}
			if closed && !overflow {
				tokens = append(tokens, uiToken{kind: 's', text: b.String(), line: startLine})
			}
			i = j
		case isUIIdentStart(c):
			start := i
			i++
			for i < len(data) && isUIIdentPart(data[i]) {
				i++
			}
			tokens = append(tokens, uiToken{kind: 'i', text: string(data[start:i]), line: line})
		case c >= '0' && c <= '9':
			start := i
			i++
			for i < len(data) && (data[i] >= '0' && data[i] <= '9' || data[i] == '.' || data[i] == '_') {
				i++
			}
			tokens = append(tokens, uiToken{kind: 'n', text: string(data[start:i]), line: line})
		default:
			tokens = append(tokens, uiToken{kind: 'p', text: string(c), line: line})
			i++
		}
	}
	return tokens
}

func isUIIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isUIIdentPart(c byte) bool {
	return isUIIdentStart(c) || (c >= '0' && c <= '9')
}

// UIImportIndex resolves local static imports against a fixed snapshot file
// manifest and tsconfig alias table.
type UIImportIndex struct {
	files     map[string]bool
	pyModules map[string]string
	tsConfigs []TSConfigAliases
}

// NewUIImportIndex indexes snapshot manifest paths for bounded static import
// resolution across Python, TypeScript, and JavaScript modules.
func NewUIImportIndex(files []string, configs []TSConfigAliases) *UIImportIndex {
	sorted := slices.Clone(files)
	slices.Sort(sorted)
	idx := &UIImportIndex{
		files:     make(map[string]bool, len(sorted)),
		pyModules: make(map[string]string),
		tsConfigs: configs,
	}
	for _, file := range sorted {
		idx.files[file] = true
		if stem, ok := strings.CutSuffix(file, ".py"); ok && !strings.Contains(stem, ".") {
			stem = strings.TrimSuffix(stem, "/__init__")
			idx.pyModules[strings.ReplaceAll(stem, "/", ".")] = file
		}
	}
	return idx
}

// ResolveImports returns sorted snapshot paths statically imported by srcRel.
func (idx *UIImportIndex) ResolveImports(srcRel, lang string, data []byte) []string {
	if idx == nil || len(data) == 0 {
		return nil
	}
	return idx.resolveImportsFromTokens(srcRel, lang, scanUISourceTokens(data, lang))
}

// ScanUIHTMLSource tokenizes source bytes once and returns both HTML path
// candidates and resolved local static imports.
func (idx *UIImportIndex) ScanUIHTMLSource(srcRel, lang string, data []byte) ([]UIHTMLPathRef, []string) {
	if len(data) == 0 {
		return nil, nil
	}
	tokens := scanUISourceTokens(data, lang)
	refs := scanUIHTMLPathRefsFromTokens(srcRel, tokens)
	var imports []string
	if idx != nil {
		imports = idx.resolveImportsFromTokens(srcRel, lang, tokens)
	}
	return refs, imports
}

func (idx *UIImportIndex) resolveImportsFromTokens(srcRel, lang string, tokens []uiToken) []string {
	if len(tokens) == 0 {
		return nil
	}
	var resolved map[string]bool
	if lang == model.LangPython {
		resolved = idx.resolvePythonImports(srcRel, tokens)
	} else {
		resolved = idx.resolveScriptImports(srcRel, tokens)
	}
	if len(resolved) == 0 {
		return nil
	}
	out := make([]string, 0, len(resolved))
	for file := range resolved {
		if file != "" && file != srcRel {
			out = append(out, file)
		}
	}
	slices.Sort(out)
	if len(out) > maxUIImportResults {
		out = out[:maxUIImportResults]
	}
	return out
}

func (idx *UIImportIndex) resolvePythonImports(srcRel string, tokens []uiToken) map[string]bool {
	out := make(map[string]bool)
	addModule := func(module string, names []string) {
		if module != "" {
			if file, ok := idx.resolvePythonModule(module); ok {
				out[file] = true
			}
		}
		for _, name := range names {
			if name == "" || name == "*" {
				continue
			}
			target := name
			if module != "" {
				target = module + "." + name
			}
			if file, ok := idx.resolvePythonModule(target); ok {
				out[file] = true
			}
		}
	}
	for i := 0; i < len(tokens); {
		tok := tokens[i]
		if uiIdent(tok, "from") {
			j := i + 1
			dots := 0
			for j < len(tokens) && uiPunct(tokens[j], ".") {
				dots++
				j++
			}
			var parts []string
			if j < len(tokens) && tokens[j].kind == 'i' && tokens[j].text != "import" {
				parts = append(parts, tokens[j].text)
				j++
				for j+1 < len(tokens) && uiPunct(tokens[j], ".") && tokens[j+1].kind == 'i' && tokens[j+1].text != "import" {
					parts = append(parts, tokens[j+1].text)
					j += 2
				}
			}
			if j >= len(tokens) || !uiIdent(tokens[j], "import") {
				i++
				continue
			}
			j++
			var names []string
			if j < len(tokens) && uiPunct(tokens[j], "(") {
				close := matchingUIToken(tokens, j, "(", ")")
				if close < 0 {
					j = len(tokens)
				} else {
					expectName := true
					for k := j + 1; k < close; k++ {
						if tokens[k].kind == 'p' && tokens[k].text == "," {
							expectName = true
							continue
						}
						if expectName && tokens[k].kind == 'i' {
							names = append(names, tokens[k].text)
							expectName = false
							continue
						}
						if !expectName && uiIdent(tokens[k], "as") {
							if k+1 < close && tokens[k+1].kind == 'i' {
								k++
							}
							continue
						}
						if tokens[k].kind == 'p' && tokens[k].text == "*" {
							names = append(names, "*")
							expectName = false
						}
					}
					j = close + 1
				}
			} else {
				expectName := true
				for j < len(tokens) {
					if expectName {
						if tokens[j].kind == 'i' {
							names = append(names, tokens[j].text)
							j++
							expectName = false
							continue
						}
						if uiPunct(tokens[j], "*") {
							names = append(names, "*")
							j++
							expectName = false
							continue
						}
						break
					}
					if uiIdent(tokens[j], "as") {
						j++
						if j < len(tokens) && tokens[j].kind == 'i' {
							j++
						}
						continue
					}
					if uiPunct(tokens[j], ",") {
						j++
						expectName = true
						continue
					}
					break
				}
			}
			module := strings.Join(parts, ".")
			if dots > 0 {
				dir := path.Dir(srcRel)
				if dir == "." {
					dir = ""
				}
				for up := 1; up < dots; up++ {
					if dir == "" {
						break
					}
					dir = path.Dir(dir)
					if dir == "." {
						dir = ""
					}
				}
				prefix := strings.ReplaceAll(dir, "/", ".")
				if prefix != "" && module != "" {
					module = prefix + "." + module
				} else if prefix != "" {
					module = prefix
				}
			}
			addModule(module, names)
			if j <= i {
				i++
			} else {
				i = j
			}
			continue
		}
		if uiIdent(tok, "import") {
			j := i + 1
			for j < len(tokens) {
				if tokens[j].kind != 'i' {
					break
				}
				parts := []string{tokens[j].text}
				j++
				for j+1 < len(tokens) && uiPunct(tokens[j], ".") && tokens[j+1].kind == 'i' {
					parts = append(parts, tokens[j+1].text)
					j += 2
				}
				addModule(strings.Join(parts, "."), nil)
				if j < len(tokens) && uiIdent(tokens[j], "as") {
					j++
					if j < len(tokens) && tokens[j].kind == 'i' {
						j++
					}
				}
				if j < len(tokens) && uiPunct(tokens[j], ",") {
					j++
					continue
				}
				break
			}
			if j <= i {
				i++
			} else {
				i = j
			}
			continue
		}
		if tok.kind == 'i' && (tok.text == "import_module" || tok.text == "__import__") && i+1 < len(tokens) && uiPunct(tokens[i+1], "(") {
			close := matchingUIToken(tokens, i+1, "(", ")")
			if close > i+1 {
				args := splitUIArgs(tokens, i+1, close)
				if len(args) > 0 {
					if module, ok := uiSingleStringArg(args[0]); ok {
						addModule(module, nil)
					}
				}
			}
		}
		i++
	}
	return out
}

func (idx *UIImportIndex) resolvePythonModule(module string) (string, bool) {
	if file, ok := idx.pyModules[module]; ok {
		return file, true
	}
	if file, ok := idx.pyModules["src."+module]; ok {
		return file, true
	}
	return "", false
}

func (idx *UIImportIndex) resolveScriptImports(srcRel string, tokens []uiToken) map[string]bool {
	out := make(map[string]bool)
	addSpec := func(spec string) {
		if file := idx.resolveScriptSpecifier(srcRel, spec); file != "" {
			out[file] = true
		}
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if uiIdent(tok, "from") && i+1 < len(tokens) && tokens[i+1].kind == 's' {
			addSpec(tokens[i+1].text)
			continue
		}
		if uiIdent(tok, "require") && i+3 < len(tokens) && uiPunct(tokens[i+1], "(") &&
			tokens[i+2].kind == 's' && uiPunct(tokens[i+3], ")") {
			addSpec(tokens[i+2].text)
			continue
		}
		if uiIdent(tok, "import") {
			if i+1 < len(tokens) && tokens[i+1].kind == 's' {
				addSpec(tokens[i+1].text)
				continue
			}
			if i+2 < len(tokens) && uiPunct(tokens[i+1], "(") && tokens[i+2].kind == 's' {
				addSpec(tokens[i+2].text)
			}
		}
	}
	return out
}

func (idx *UIImportIndex) resolveScriptSpecifier(srcRel, spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.ContainsAny(spec, "\x00\\") {
		return ""
	}
	if spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		return idx.probeScriptModule(path.Join(path.Dir(srcRel), spec))
	}
	if strings.HasPrefix(spec, "/") || strings.Contains(spec, "://") {
		return ""
	}
	config := idx.nearestTSConfig(srcRel)
	if config == nil {
		return ""
	}
	key, capture := uiAliasPattern(config, spec)
	if key == "" {
		if config.BaseURL == "" {
			return ""
		}
		return idx.probeScriptModule(path.Join(config.BaseURL, spec))
	}
	for _, target := range config.Targets(key) {
		if strings.Count(target, "*") > 1 {
			continue
		}
		file := idx.probeScriptModule(path.Clean(strings.Replace(target, "*", capture, 1)))
		if file != "" {
			return file
		}
	}
	return ""
}

func (idx *UIImportIndex) nearestTSConfig(file string) *TSConfigAliases {
	var nearest *TSConfigAliases
	for i := range idx.tsConfigs {
		c := &idx.tsConfigs[i]
		if c.Dir == "." || strings.HasPrefix(file, c.Dir+"/") {
			if nearest == nil || nearest.Dir == "." || len(c.Dir) > len(nearest.Dir) {
				nearest = c
			}
		}
	}
	return nearest
}

func uiAliasPattern(config *TSConfigAliases, spec string) (string, string) {
	if _, ok := config.Paths[spec]; ok {
		return spec, ""
	}
	longest := -1
	var key, capture string
	for _, pattern := range config.PatternOrder {
		prefix, suffix, ok := strings.Cut(pattern, "*")
		if !ok || len(config.Paths[pattern]) == 0 || strings.Contains(suffix, "*") ||
			len(prefix) <= longest || len(spec) < len(prefix)+len(suffix) ||
			!strings.HasPrefix(spec, prefix) || !strings.HasSuffix(spec, suffix) {
			continue
		}
		key, capture, longest = pattern, spec[len(prefix):len(spec)-len(suffix)], len(prefix)
	}
	return key, capture
}

func (idx *UIImportIndex) probeScriptModule(base string) string {
	base = path.Clean(base)
	if base == "." || base == ".." || strings.HasPrefix(base, "../") || strings.HasPrefix(base, "/") || strings.ContainsAny(base, "\x00\\") {
		return ""
	}
	if idx.files[base] {
		return base
	}
	ext := path.Ext(base)
	all := []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
	var suffixes []string
	switch ext {
	case ".js":
		suffixes = []string{".ts", ".tsx", ".jsx"}
	case ".mjs":
		suffixes = []string{".mts"}
	case ".cjs":
		suffixes = []string{".cts"}
	case ".ts", ".tsx", ".mts", ".cts", ".jsx":
	default:
		ext = ""
		suffixes = all
	}
	for _, suffix := range suffixes {
		probe := strings.TrimSuffix(base, ext) + suffix
		if idx.files[probe] {
			return probe
		}
	}
	for _, suffix := range all {
		probe := path.Join(base, "index"+suffix)
		if idx.files[probe] {
			return probe
		}
	}
	return ""
}
