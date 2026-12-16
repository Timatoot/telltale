package rules

import (
"os"
"path/filepath"
"strings"
"github.com/Timatoot/telltale/internal/opengrep"
)

var safeFSNL = string([]byte{10})

type safeFSAssign struct {
rhs string
line int
}

func safeFSIsIdentChar(c byte) bool {
return c == 95 || c == 36 || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
}

func safeFSContainsWord(text string, word string) bool {
if word == "" {
return false
}
start := 0
for start < len(text) {
idx := strings.Index(text[start:], word)
if idx < 0 {
return false
}
pos := start + idx
beforeOK := pos == 0 || !safeFSIsIdentChar(text[pos-1])
afterPos := pos + len(word)
afterOK := afterPos >= len(text) || !safeFSIsIdentChar(text[afterPos])
if beforeOK && afterOK {
return true
}
start = pos + 1
}
return false
}

func safeFSIdentTokens(text string) []string {
tokens := []string{}
i := 0
for i < len(text) {
c := text[i]
if safeFSIsIdentChar(c) && !(c >= 48 && c <= 57) {
j := i + 1
for j < len(text) && safeFSIsIdentChar(text[j]) {
j++
}
tokens = append(tokens, text[i:j])
i = j
} else {
i++
}
}
return tokens
}

func safeFSParseAssign(line string) (string, string, bool) {
trimmed := strings.TrimSpace(line)
for {
if strings.HasPrefix(trimmed, "const ") {
trimmed = strings.TrimSpace(trimmed[6:])
continue
}
if strings.HasPrefix(trimmed, "let ") {
trimmed = strings.TrimSpace(trimmed[4:])
continue
}
if strings.HasPrefix(trimmed, "var ") {
trimmed = strings.TrimSpace(trimmed[4:])
continue
}
break
}
eq := strings.Index(trimmed, "=")
if eq <= 0 {
return "", "", false
}
if eq+1 < len(trimmed) && (trimmed[eq+1] == 61 || trimmed[eq+1] == 62) {
return "", "", false
}
prev := trimmed[eq-1]
if prev == 61 || prev == 60 || prev == 62 || prev == 33 {
return "", "", false
}
left := strings.TrimSpace(trimmed[:eq])
if colon := strings.Index(left, ":"); colon >= 0 {
left = strings.TrimSpace(left[:colon])
}
if left == "" || strings.Contains(left, " ") || strings.Contains(left, ".") || strings.Contains(left, "(") {
return "", "", false
}
for i := 0; i < len(left); i++ {
if !safeFSIsIdentChar(left[i]) {
return "", "", false
}
}
if left[0] >= 48 && left[0] <= 57 {
return "", "", false
}
rhs := strings.TrimSpace(trimmed[eq+1:])
if rhs == "" {
return "", "", false
}
return left, rhs, true
}

func safeFSCallNames(text string) []string {
names := []string{}
i := 0
for i < len(text) {
c := text[i]
if safeFSIsIdentChar(c) && !(c >= 48 && c <= 57) {
j := i + 1
for j < len(text) && safeFSIsIdentChar(text[j]) {
j++
}
name := text[i:j]
k := j
for k < len(text) && text[k] == 32 {
k++
}
if k < len(text) && text[k] == 40 {
names = append(names, name)
}
i = j
} else {
i++
}
}
return names
}

func safeFSIndent(line string) int {
n := 0
for n < len(line) && (line[n] == 32 || line[n] == 9) {
n++
}
return n
}

func safeFSHelperBodies(lines []string) map[string]string {
result := map[string]string{}
for i, line := range lines {
trimmed := strings.TrimSpace(line)
name := ""
isPython := false
if strings.HasPrefix(trimmed, "def ") {
isPython = true
toks := safeFSIdentTokens(trimmed)
if len(toks) >= 2 {
name = toks[1]
}
} else if strings.Contains(trimmed, "function ") {
toks := safeFSIdentTokens(trimmed)
for idx, tok := range toks {
if tok == "function" && idx+1 < len(toks) {
candidate := toks[idx+1]
if strings.Contains(trimmed, "function "+candidate+"(") {
name = candidate
}
break
}
}
}
if name == "" && strings.HasPrefix(trimmed, "const ") && strings.Contains(trimmed, "=>") {
toks := safeFSIdentTokens(trimmed)
if len(toks) >= 2 {
name = toks[1]
}
}
if name == "" {
continue
}
indent := safeFSIndent(line)
end := i + 40
if end > len(lines) {
end = len(lines)
}
bodyEnd := end
for j := i + 1; j < end; j++ {
l := lines[j]
t := strings.TrimSpace(l)
if t == "" {
continue
}
if isPython {
if safeFSIndent(l) <= indent {
bodyEnd = j
break
}
} else if t == "}" && safeFSIndent(l) <= indent {
bodyEnd = j + 1
break
}
}
result[name] = strings.Join(lines[i:bodyEnd], safeFSNL)
}
return result
}

func safeFSIsContainmentBody(body string) bool {
hasResolve := strings.Contains(body, "realpath(") || strings.Contains(body, ".resolve(") || strings.Contains(body, "path.resolve(")
if !hasResolve {
return false
}
hasPred := strings.Contains(body, "is_relative_to(") || strings.Contains(body, "relative_to(") || strings.Contains(body, ".parents") || strings.Contains(body, "isPathInside(") || strings.Contains(body, "commonpath(") || (strings.Contains(body, "relative(") && strings.Contains(body, "startsWith"))
if !hasPred {
return false
}
return strings.Contains(body, "raise") || strings.Contains(body, "throw")
}

func safeFSIsTransformBody(body string) bool {
if strings.Contains(body, "basename(") {
return true
}
if strings.Contains(body, ".name") && strings.Contains(body, "Path(") {
return true
}
if strings.Contains(body, "split(") && strings.Contains(body, "pop") {
return true
}
if strings.Contains(body, "re.sub(") && strings.Contains(body, "[^") {
return true
}
if strings.Contains(body, ".replace(") && strings.Contains(body, "[^") {
return true
}
if strings.Contains(body, "slugify") {
return true
}
return false
}

func safeFSIsValidatorName(name string) bool {
lower := strings.ToLower(name)
hasPrefix := strings.Contains(lower, "require") || strings.Contains(lower, "validate") || strings.Contains(lower, "assert") || strings.Contains(lower, "ensure") || strings.Contains(lower, "resolve") || strings.Contains(lower, "confine") || strings.Contains(lower, "safepath")
if !hasPrefix {
return false
}
return strings.Contains(lower, "path") || strings.Contains(lower, "file") || strings.Contains(lower, "inside") || strings.Contains(lower, "within") || strings.Contains(lower, "workspace") || strings.Contains(lower, "root")
}

func safeFSIsGeneratedRHS(rhs string) bool {
tokens := []string{"mkdtemp", "NamedTemporaryFile", "mkstemp", "TemporaryDirectory", "randomUUID", "uuid4", "uuid.uuid", "mktemp", "tmpdir()", "generate_"}
for _, t := range tokens {
if strings.Contains(rhs, t) {
return true
}
}
return false
}

func safeFSIsLookupRHS(rhs string, param string) bool {
search := rhs
for {
idx := strings.Index(search, ".get(")
if idx < 0 {
break
}
rest := strings.TrimSpace(search[idx+5:])
if strings.HasPrefix(rest, param) {
after := len(param)
if after >= len(rest) || !safeFSIsIdentChar(rest[after]) {
return true
}
}
search = search[idx+5:]
}
search = rhs
for {
idx := strings.Index(search, "[")
if idx < 0 {
break
}
rest := strings.TrimSpace(search[idx+1:])
if strings.HasPrefix(rest, param) {
after := len(param)
if after < len(rest) {
tail := strings.TrimSpace(rest[after:])
if strings.HasPrefix(tail, "]") {
return true
}
}
}
search = search[idx+1:]
}
return false
}

func safeFSIsSanitizerRHS(rhs string, param string, derived map[string]bool, helpers map[string]string) bool {
involves := safeFSContainsWord(rhs, param)
if !involves {
for v := range derived {
if v != param && safeFSContainsWord(rhs, v) {
involves = true
break
}
}
}
if !involves {
return false
}
if strings.Contains(rhs, "basename(") {
return true
}
if strings.Contains(rhs, ".name") && strings.Contains(rhs, "Path(") {
return true
}
if strings.Contains(rhs, "split(") && (strings.Contains(rhs, ".pop(") || strings.Contains(rhs, "[-1]") || strings.Contains(rhs, ".at(-1)")) {
return true
}
if strings.Contains(rhs, "rsplit(") {
return true
}
if strings.Contains(rhs, "re.sub(") && strings.Contains(rhs, "[^") {
return true
}
if strings.Contains(rhs, ".replace(") && strings.Contains(rhs, "[^") {
return true
}
if strings.Contains(rhs, "slugify") {
return true
}
if strings.Contains(rhs, ".hex()") {
return true
}
for _, name := range safeFSCallNames(rhs) {
if body, ok := helpers[name]; ok && safeFSIsTransformBody(body) {
return true
}
lower := strings.ToLower(name)
if strings.Contains(lower, "slugify") || strings.Contains(lower, "safe_name") || strings.Contains(lower, "safe_path") || strings.Contains(lower, "sanitize") {
return true
}
}
return false
}

func safeFSSplitTopLevel(s string) []string {
parts := []string{}
depth := 0
inS := false
inD := false
inB := false
esc := false
start := 0
for i := 0; i < len(s); i++ {
c := s[i]
if esc {
esc = false
continue
}
if c == 92 {
esc = true
continue
}
if inS {
if c == 39 {
inS = false
}
continue
}
if inD {
if c == 34 {
inD = false
}
continue
}
if inB {
if c == 96 {
inB = false
}
continue
}
switch c {
case 39:
inS = true
case 34:
inD = true
case 96:
inB = true
case 40, 91, 123:
depth++
case 41, 93, 125:
depth--
case 44:
if depth == 0 {
parts = append(parts, s[start:i])
start = i + 1
}
}
}
parts = append(parts, s[start:])
return parts
}

func safeFSJoinArgs(text string) []string {
idx := strings.Index(text, "join(")
if idx < 0 {
return nil
}
start := idx + 5
depth := 1
inS := false
inD := false
inB := false
esc := false
for i := start; i < len(text); i++ {
c := text[i]
if esc {
esc = false
continue
}
if c == 92 {
esc = true
continue
}
if inS {
if c == 39 {
inS = false
}
continue
}
if inD {
if c == 34 {
inD = false
}
continue
}
if inB {
if c == 96 {
inB = false
}
continue
}
switch c {
case 39:
inS = true
case 34:
inD = true
case 96:
inB = true
case 40:
depth++
case 41:
depth--
if depth == 0 {
return safeFSSplitTopLevel(text[start:i])
}
}
}
return nil
}

func safeFSSplitPathDivision(s string) []string {
parts := []string{}
inS := false
inD := false
inB := false
esc := false
start := 0
for i := 0; i < len(s); i++ {
c := s[i]
if esc {
esc = false
continue
}
if c == 92 {
esc = true
continue
}
if inS {
if c == 39 {
inS = false
}
continue
}
if inD {
if c == 34 {
inD = false
}
continue
}
if inB {
if c == 96 {
inB = false
}
continue
}
switch c {
case 39:
inS = true
case 34:
inD = true
case 96:
inB = true
case 47:
parts = append(parts, s[start:i])
start = i + 1
}
}
parts = append(parts, s[start:])
return parts
}

func safeFSIsLiteralArg(t string) bool {
t = strings.TrimSpace(t)
if t == "" {
return false
}
if strings.HasPrefix(t, "f") && len(t) > 1 && (t[1] == 34 || t[1] == 39) {
if strings.Contains(t, "{") {
return false
}
return true
}
if t[0] == 34 || t[0] == 39 {
return true
}
if t[0] == 96 {
if strings.Contains(t, "${") {
return false
}
return true
}
return false
}

func safeFSIsFixedJoinRHS(rhs string) bool {
args := safeFSJoinArgs(rhs)
if len(args) >= 2 {
allLit := true
for _, a := range args[1:] {
if !safeFSIsLiteralArg(a) {
allLit = false
break
}
}
if allLit {
return true
}
}
parts := safeFSSplitPathDivision(rhs)
if len(parts) >= 2 {
allLit := true
for _, p := range parts[1:] {
t := strings.TrimSpace(p)
t = strings.TrimSuffix(t, ")")
t = strings.TrimSpace(t)
if !safeFSIsLiteralArg(t) {
allLit = false
break
}
}
if allLit {
return true
}
}
return false
}

func safeFSIsBaseJoinLine(line string, param string) bool {
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "if ") || strings.HasPrefix(trimmed, "if(") || strings.HasPrefix(trimmed, "while ") || strings.Contains(line, "startswith(") || strings.Contains(line, "startsWith(") {
return false
}
args := safeFSJoinArgs(line)
if len(args) >= 2 && safeFSContainsWord(args[0], param) {
for _, a := range args[1:] {
if safeFSContainsWord(a, param) {
return false
}
}
return true
}
parts := safeFSSplitPathDivision(line)
if len(parts) >= 2 && safeFSContainsWord(parts[0], param) {
for _, p := range parts[1:] {
if safeFSContainsWord(p, param) {
return false
}
}
return true
}
return false
}

func safeFSIsUppercaseIdent(s string) bool {
if len(s) < 2 {
return false
}
hasLetter := false
for i := 0; i < len(s); i++ {
c := s[i]
if c >= 97 && c <= 122 {
return false
}
if c >= 65 && c <= 90 {
hasLetter = true
}
}
return hasLetter
}

func safeFSIsFixedBase(first string, derived map[string]bool, param string) bool {
t := strings.TrimSpace(first)
if t == "" {
return false
}
if t[0] == 34 || t[0] == 39 || t[0] == 96 {
return true
}
for _, id := range safeFSIdentTokens(t) {
if id == "path" || id == "Path" {
continue
}
if safeFSIsUppercaseIdent(id) {
return true
}
if !derived[id] && id != param {
return true
}
}
return false
}

func safeFSSanitizedBaseOK(rhs string, sanitized map[string]bool, derived map[string]bool, param string) bool {
pos := -1
for v := range sanitized {
idx := strings.Index(rhs, v)
if idx >= 0 && (pos < 0 || idx < pos) {
pos = idx
}
}
if pos < 0 {
args := safeFSJoinArgs(rhs)
if len(args) >= 2 && safeFSIsFixedBase(args[0], derived, param) {
return true
}
parts := safeFSSplitPathDivision(rhs)
if len(parts) >= 2 && safeFSIsFixedBase(parts[0], derived, param) {
return true
}
return false
}
prefix := rhs[:pos]
for i := 0; i < len(prefix); i++ {
if prefix[i] == 34 || prefix[i] == 39 || prefix[i] == 96 {
return true
}
}
for _, id := range safeFSIdentTokens(prefix) {
if id == "path" || id == "Path" || id == "join" || id == "f" {
continue
}
if safeFSIsUppercaseIdent(id) {
return true
}
if !derived[id] && id != param {
return true
}
}
return false
}

func safeFSIsNoParamFixedRHS(rhs string, varName string, assigns map[string]safeFSAssign, param string, sanitized map[string]bool, lookupVars map[string]bool, validatorVars map[string]bool, generatedVars map[string]bool) bool {
if safeFSContainsWord(rhs, param) {
return false
}
toks := safeFSIdentTokens(rhs)
for _, r := range toks {
if r == varName || sanitized[r] || lookupVars[r] || validatorVars[r] || generatedVars[r] {
continue
}
if a, ok := assigns[r]; ok && safeFSContainsWord(a.rhs, param) {
return false
}
}
for i := 0; i < len(rhs); i++ {
if rhs[i] == 34 || rhs[i] == 39 || rhs[i] == 96 {
return true
}
}
for _, id := range toks {
if safeFSIsUppercaseIdent(id) {
return true
}
}
return safeFSIsGeneratedRHS(rhs)
}

func safeFSHasStrongGuard(preLines []string, param string, derived map[string]bool, assigns map[string]safeFSAssign, sinkVars []string, sinkText string) bool {
resolveIdx := -1
resolveVar := ""
for i, line := range preLines {
if !(strings.Contains(line, "realpath(") || strings.Contains(line, ".resolve(") || strings.Contains(line, "path.resolve(")) {
continue
}
involves := safeFSContainsWord(line, param)
if !involves {
for d := range derived {
if safeFSContainsWord(line, d) {
involves = true
break
}
}
}
if involves {
resolveIdx = i
if name, _, ok := safeFSParseAssign(line); ok {
resolveVar = name
}
break
}
}
if resolveIdx < 0 {
return false
}
predicateIdx := -1
for i := resolveIdx; i < len(preLines); i++ {
line := preLines[i]
isPred := strings.Contains(line, "is_relative_to(") || strings.Contains(line, "relative_to(") || strings.Contains(line, ".parents") || strings.Contains(line, "isPathInside(") || strings.Contains(line, "commonpath(") || (strings.Contains(line, "relative(") && strings.Contains(line, "startsWith"))
if isPred {
predicateIdx = i
break
}
}
if predicateIdx < 0 {
joined := strings.Join(preLines, safeFSNL)
if strings.Contains(joined, "relative(") && strings.Contains(joined, "startsWith") && strings.Contains(joined, "..") {
for i, line := range preLines {
if strings.Contains(line, "startsWith") {
predicateIdx = i
break
}
}
}
}
if predicateIdx < 0 {
return false
}
abortFound := false
for i := predicateIdx; i < len(preLines) && i <= predicateIdx+8; i++ {
if strings.Contains(preLines[i], "raise") || strings.Contains(preLines[i], "throw") {
abortFound = true
break
}
}
if !abortFound {
return false
}
if resolveVar != "" {
for _, v := range sinkVars {
if v == resolveVar {
return true
}
if a, ok := assigns[v]; ok && safeFSContainsWord(a.rhs, resolveVar) {
return true
}
}
if safeFSContainsWord(sinkText, resolveVar) {
return true
}
}
return len(sinkVars) > 0 || safeFSContainsWord(sinkText, param)
}

func safeFSHasMembershipGuard(preLines []string, param string) bool {
for i, line := range preLines {
if !safeFSContainsWord(line, param) {
continue
}
isGuard := false
if strings.Contains(line, param+" not in ") {
isGuard = true
}
if strings.Contains(line, "includes("+param) {
isGuard = true
}
if strings.Contains(line, "fullmatch(") {
isGuard = true
}
if strings.Contains(line, "re.match(") || strings.Contains(line, "re.fullmatch(") {
isGuard = true
}
if strings.Contains(line, ".test("+param) {
isGuard = true
}
if !isGuard {
continue
}
if strings.Contains(line, "raise") || strings.Contains(line, "throw") {
return true
}
for j := i; j < len(preLines) && j <= i+4; j++ {
if strings.Contains(preLines[j], "raise") || strings.Contains(preLines[j], "throw") || strings.Contains(preLines[j], "return") {
return true
}
}
}
return false
}

func safeFSFileLooksLikeSink(lines []string, m opengrep.SinkMatch) bool {
sinkStart := m.Span.StartLine
if sinkStart == 0 {
sinkStart = m.CallSpan.StartLine
}
if sinkStart <= 0 || sinkStart > len(lines) {
return false
}
line := lines[sinkStart-1]
if m.NormalizedCallee != "" {
parts := strings.Split(m.NormalizedCallee, ".")
last := parts[len(parts)-1]
if last != "" && strings.Contains(line, last) {
return true
}
}
if m.TaintedParameter != "" && safeFSContainsWord(line, m.TaintedParameter) {
return true
}
return strings.Contains(line, "read") || strings.Contains(line, "write") || strings.Contains(line, "unlink") || strings.Contains(line, "remove") || strings.Contains(line, "open")
}

func safeFSFindByBase(root string, base string, m opengrep.SinkMatch, maxDepth int) ([]string, bool) {
var found []string
count := 0
_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
if err != nil {
return nil
}
if found != nil {
if d.IsDir() {
return filepath.SkipDir
}
return nil
}
count++
if count > 20000 {
if d.IsDir() {
return filepath.SkipDir
}
return nil
}
if d.IsDir() {
name := d.Name()
if name == ".git" || name == "node_modules" || name == "vendor" {
return filepath.SkipDir
}
rel, rerr := filepath.Rel(root, path)
if rerr == nil && rel != "." && strings.Count(rel, string(filepath.Separator)) > maxDepth {
return filepath.SkipDir
}
return nil
}
if filepath.Base(path) != base {
return nil
}
data, rerr := os.ReadFile(path)
if rerr != nil {
return nil
}
lines := strings.Split(string(data), safeFSNL)
if safeFSFileLooksLikeSink(lines, m) {
found = lines
}
return nil
})
return found, found != nil
}

func safeFSReadLines(m opengrep.SinkMatch) ([]string, bool) {
candidates := []string{m.Span.Path, m.HandlerSpan.Path, m.CallSpan.Path}
seen := map[string]bool{}
for _, p := range candidates {
if p == "" || seen[p] {
continue
}
seen[p] = true
if data, err := os.ReadFile(p); err == nil {
return strings.Split(string(data), safeFSNL), true
}
if wd, err := os.Getwd(); err == nil {
joined := filepath.Join(wd, p)
if data, err := os.ReadFile(joined); err == nil {
return strings.Split(string(data), safeFSNL), true
}
}
}
for _, a := range os.Args[1:] {
if strings.HasPrefix(a, "-") {
continue
}
info, err := os.Stat(a)
if err != nil {
continue
}
dir := a
if !info.IsDir() {
dir = filepath.Dir(a)
}
for _, p := range candidates {
if p == "" {
continue
}
if data, err := os.ReadFile(filepath.Join(dir, p)); err == nil {
return strings.Split(string(data), safeFSNL), true
}
if data, err := os.ReadFile(filepath.Join(dir, filepath.Base(p))); err == nil {
lines := strings.Split(string(data), safeFSNL)
if safeFSFileLooksLikeSink(lines, m) {
return lines, true
}
}
}
if len(candidates) > 0 && candidates[0] != "" {
if lines, ok := safeFSFindByBase(dir, filepath.Base(candidates[0]), m, 6); ok {
return lines, true
}
}
}
base := ""
for _, p := range candidates {
if p != "" {
base = filepath.Base(p)
break
}
}
if base == "" {
return nil, false
}
if wd, err := os.Getwd(); err == nil {
if lines, ok := safeFSFindByBase(wd, base, m, 6); ok {
return lines, true
}
}
if lines, ok := safeFSFindByBase(os.TempDir(), base, m, 4); ok {
return lines, true
}
return nil, false
}

func safeFSBodyStartIndex(preLines []string) int {
bodyStart := 0
for i, line := range preLines {
if safeFSIndent(line) > 2 {
continue
}
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "def ") {
end := i
for end < len(preLines) && end < i+6 {
if strings.HasSuffix(strings.TrimSpace(preLines[end]), ":") {
break
}
end++
}
if end < len(preLines) {
bodyStart = end + 1
}
continue
}
if strings.Contains(line, "=> {") || strings.Contains(line, "=>{") {
if strings.Contains(line, ".tool(") || strings.HasPrefix(trimmed, "async (") || strings.HasPrefix(trimmed, "async(") {
bodyStart = i + 1
}
continue
}
if strings.Contains(line, "async function ") || strings.HasPrefix(trimmed, "function ") {
if strings.Contains(line, "{") {
bodyStart = i + 1
}
continue
}
}
return bodyStart
}

func isSafeFSPathContext(m opengrep.SinkMatch) bool {
param := m.TaintedParameter
if param == "" {
return false
}
lines, ok := safeFSReadLines(m)
if !ok {
return false
}
sinkStart := m.Span.StartLine
if sinkStart == 0 {
sinkStart = m.CallSpan.StartLine
}
if sinkStart <= 0 || sinkStart > len(lines) {
return false
}
sinkEnd := m.Span.EndLine
if sinkEnd == 0 {
sinkEnd = m.CallSpan.EndLine
}
if sinkEnd < sinkStart {
sinkEnd = sinkStart
}
if sinkEnd > len(lines) {
sinkEnd = len(lines)
}
handlerStart := m.HandlerSpan.StartLine
if handlerStart <= 0 || handlerStart > sinkStart {
handlerStart = sinkStart - 80
if handlerStart < 1 {
handlerStart = 1
}
}
sinkText := strings.Join(lines[sinkStart-1:sinkEnd], safeFSNL)
var preLines []string
if sinkStart-1 >= handlerStart-1 {
preLines = lines[handlerStart-1 : sinkStart-1]
if bs := safeFSBodyStartIndex(preLines); bs > 0 && bs <= len(preLines) {
preLines = preLines[bs:]
handlerStart += bs
}
}
assigns := map[string]safeFSAssign{}
for idx, line := range preLines {
name, rhs, ok2 := safeFSParseAssign(line)
if !ok2 {
continue
}
assigns[name] = safeFSAssign{rhs: rhs, line: handlerStart - 1 + idx}
}
helpers := safeFSHelperBodies(lines)
derived := map[string]bool{param: true}
for changed := true; changed; {
changed = false
for v, a := range assigns {
if derived[v] {
continue
}
for d := range derived {
if safeFSContainsWord(a.rhs, d) {
derived[v] = true
changed = true
break
}
}
}
}
sanitized := map[string]bool{}
for changed := true; changed; {
changed = false
for v, a := range assigns {
if sanitized[v] {
continue
}
if safeFSIsSanitizerRHS(a.rhs, param, derived, helpers) {
sanitized[v] = true
changed = true
}
}
}
lookupVars := map[string]bool{}
for v, a := range assigns {
if safeFSIsLookupRHS(a.rhs, param) {
lookupVars[v] = true
}
}
validatorVars := map[string]bool{}
for v, a := range assigns {
for _, name := range safeFSCallNames(a.rhs) {
involves := safeFSContainsWord(a.rhs, param)
if !involves {
for d := range derived {
if safeFSContainsWord(a.rhs, d) {
involves = true
break
}
}
}
if !involves {
continue
}
if body, ok3 := helpers[name]; ok3 && safeFSIsContainmentBody(body) {
validatorVars[v] = true
}
if _, ok3 := helpers[name]; !ok3 && safeFSIsValidatorName(name) {
validatorVars[v] = true
}
}
}
generatedVars := map[string]bool{}
for v, a := range assigns {
if safeFSIsGeneratedRHS(a.rhs) && !safeFSContainsWord(a.rhs, param) {
generatedVars[v] = true
}
}
closure := func(start map[string]bool) map[string]bool {
out := map[string]bool{}
for k, v := range start {
if v {
out[k] = true
}
}
for changed := true; changed; {
changed = false
for v, a := range assigns {
if out[v] {
continue
}
for s := range out {
if safeFSContainsWord(a.rhs, s) {
out[v] = true
changed = true
break
}
}
}
}
return out
}
lookupDerived := closure(lookupVars)
validatorDerived := closure(validatorVars)
sanitizedDerived := closure(sanitized)
generatedDerived := closure(generatedVars)
sinkVars := []string{}
for v := range assigns {
if safeFSContainsWord(sinkText, v) {
sinkVars = append(sinkVars, v)
}
}
paramSafe := true
for _, line := range preLines {
if !safeFSContainsWord(line, param) {
continue
}
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "def ") || strings.Contains(line, "z.string") || strings.Contains(line, "z.enum") || strings.Contains(line, "z.number") || strings.Contains(line, "z.boolean") || strings.Contains(line, "z.object") || strings.Contains(line, "z.array") || strings.Contains(line, ": z.") || strings.Contains(line, ".tool(") || strings.HasPrefix(trimmed, "async ({") || strings.HasPrefix(trimmed, "async(") || strings.HasPrefix(trimmed, "async function") || strings.HasPrefix(trimmed, "function ") || (strings.HasPrefix(trimmed, "{") && strings.Contains(line, "z.")) || trimmed == param || trimmed == param+"," {
continue
}
if safeFSIsLookupRHS(line, param) {
continue
}
if safeFSIsSanitizerRHS(line, param, derived, helpers) {
continue
}
isVal := false
for _, name := range safeFSCallNames(line) {
if body, ok3 := helpers[name]; ok3 && safeFSIsContainmentBody(body) {
isVal = true
break
}
if _, ok3 := helpers[name]; !ok3 && safeFSIsValidatorName(name) {
isVal = true
break
}
}
if isVal {
continue
}
if strings.Contains(line, "==") || strings.Contains(line, "!=") || strings.Contains(line, " not in ") || strings.Contains(line, " in ") || strings.Contains(line, "includes("+param) {
continue
}
if strings.Contains(line, "realpath(") || strings.Contains(line, ".resolve(") || strings.Contains(line, "path.resolve(") {
continue
}
if safeFSIsGeneratedRHS(line) {
continue
}
if safeFSIsBaseJoinLine(line, param) {
continue
}
if strings.Contains(line, ".test("+param) || strings.Contains(line, "fullmatch(") || strings.Contains(line, "re.match(") || strings.Contains(line, "re.fullmatch(") {
continue
}
paramSafe = false
break
}
if paramSafe && safeFSContainsWord(sinkText, param) {
isWrite := strings.Contains(m.RuleID, "write") || strings.Contains(sinkText, "writeFile") || strings.Contains(sinkText, "write_text") || strings.Contains(sinkText, "writeBytes")
if !(isWrite && len(sinkVars) > 0) {
paramSafe = false
}
}
if !paramSafe {
return false
}
for _, v := range sinkVars {
if lookupDerived[v] {
return true
}
}
for v := range lookupVars {
if safeFSContainsWord(sinkText, v) {
return true
}
}
for _, v := range sinkVars {
if validatorDerived[v] {
return true
}
}
for v := range validatorVars {
if safeFSContainsWord(sinkText, v) {
return true
}
}
for _, v := range sinkVars {
if sanitizedDerived[v] {
if a, ok3 := assigns[v]; ok3 && safeFSSanitizedBaseOK(a.rhs, sanitized, derived, param) {
return true
}
if sanitized[v] {
if a, ok3 := assigns[v]; ok3 && safeFSSanitizedBaseOK(a.rhs, sanitized, derived, param) {
return true
}
}
}
}
for v := range sanitized {
if safeFSContainsWord(sinkText, v) {
return true
}
}
for _, v := range sinkVars {
if generatedDerived[v] {
return true
}
a := assigns[v]
if safeFSIsFixedJoinRHS(a.rhs) {
return true
}
if safeFSIsNoParamFixedRHS(a.rhs, v, assigns, param, sanitized, lookupVars, validatorVars, generatedVars) {
return true
}
}
if safeFSIsFixedJoinRHS(sinkText) {
return true
}
if safeFSHasStrongGuard(preLines, param, derived, assigns, sinkVars, sinkText) {
return true
}
if safeFSHasMembershipGuard(preLines, param) {
return true
}
return false
}
