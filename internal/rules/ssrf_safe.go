package rules

import (
"regexp"
"sort"
"strings"
"github.com/Timatoot/telltale/internal/opengrep"
)

var (
ssrfAssignRe = regexp.MustCompile(`^\s*(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?)\s*;?\s*$`)
ssrfIdentRe = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
ssrfHostRe = regexp.MustCompile(`https?://([A-Za-z0-9.-]+)(:[0-9]*)?`)
ssrfBaseRe = regexp.MustCompile(`(?i)(baseURL|base_url|baseUrl|prefixUrl)\s*[:=]\s*[^A-Za-z0-9]*https?://[A-Za-z0-9.-]+`)
ssrfCallRe = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
ssrfJSONRe = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\.json\s*\(`)
ssrfRecvRe = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:get|post|put|patch|delete|head|request|fetch)\s*\(`)
)

func ssrfStringLiteral(s string) (string, bool) {
s = strings.TrimSpace(s)
if len(s) < 2 {
return "", false
}
q := s[0]
if (q == 34 || q == 39 || q == 96) && s[len(s)-1] == q {
inner := s[1 : len(s)-1]
if strings.Contains(inner, "${") {
return "", false
}
return inner, true
}
return "", false
}

func ssrfCollect(lines []string) (map[string]string, map[string]string) {
assignments := make(map[string]string)
consts := make(map[string]string)
propD := regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*\x22([^\x22]*)\x22`)
propS := regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*\x27([^\x27]*)\x27`)
for _, line := range lines {
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "if ") || strings.HasPrefix(trimmed, "if(") || strings.HasPrefix(trimmed, "for ") || strings.HasPrefix(trimmed, "while") || strings.HasPrefix(trimmed, "return") {
continue
}
m := ssrfAssignRe.FindStringSubmatch(line)
if m == nil {
continue
}
name := m[1]
rhs := strings.TrimSpace(m[2])
rhs = strings.TrimSuffix(rhs, ";")
rhs = strings.TrimSpace(rhs)
if strings.HasPrefix(rhs, "=") {
continue
}
switch name {
case "if", "for", "while", "return", "const", "let", "var":
continue
}
assignments[name] = rhs
if lit, ok := ssrfStringLiteral(rhs); ok {
consts[name] = lit
}
if strings.HasPrefix(rhs, "{") {
for _, pm := range propD.FindAllStringSubmatch(rhs, -1) {
consts[name+"."+pm[1]] = pm[2]
}
for _, pm := range propS.FindAllStringSubmatch(rhs, -1) {
consts[name+"."+pm[1]] = pm[2]
}
}
}
return assignments, consts
}

func ssrfExpandConsts(expr string, consts map[string]string) string {
if len(consts) == 0 {
return expr
}
keys := make([]string, 0, len(consts))
for k := range consts {
keys = append(keys, k)
}
sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
out := expr
for iter := 0; iter < 3; iter++ {
changed := false
for _, k := range keys {
v := consts[k]
if strings.Contains(k, ".") {
if strings.Contains(out, k) {
out = strings.ReplaceAll(out, k, v)
changed = true
}
} else {
re := regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `\b`)
if re.MatchString(out) {
out = re.ReplaceAllLiteralString(out, v)
changed = true
}
}
}
if !changed {
break
}
}
return out
}

func ssrfIdents(s string) []string {
return ssrfIdentRe.FindAllString(s, -1)
}

func ssrfSinkText(m opengrep.SinkMatch, lines []string) (string, int) {
start := m.Span.StartLine
end := m.Span.EndLine
if m.CallSpan.StartLine != 0 {
if start == 0 || m.CallSpan.StartLine < start {
start = m.CallSpan.StartLine
}
if m.CallSpan.EndLine > end {
end = m.CallSpan.EndLine
}
}
if start < 1 {
start = 1
}
if end < start {
end = start
}
if end > len(lines) {
end = len(lines)
}
if start > len(lines) {
return "", start
}
return strings.Join(lines[start-1:end], string([]byte{10})), start
}

func ssrfFixedHostLiteral(expr string) bool {
loc := ssrfHostRe.FindStringSubmatchIndex(expr)
if loc == nil {
return false
}
host := expr[loc[2]:loc[3]]
if host == "localhost" || host == "127.0.0.1" {
return true
}
return strings.Contains(host, ".")
}

func ssrfIsFixedHostExpr(expr string, taint string, paramType string) bool {
if taint == "" {
return false
}
idx := strings.Index(expr, taint)
if idx < 0 {
return false
}
prefix := expr[:idx]
loc := ssrfHostRe.FindStringSubmatchIndex(prefix)
if loc == nil {
return false
}
host := prefix[loc[2]:loc[3]]
if host == "" {
return false
}
if host != "localhost" && host != "127.0.0.1" && !strings.Contains(host, ".") {
return false
}
afterHost := prefix[loc[3]:]
if !strings.Contains(afterHost, "/") && !strings.Contains(afterHost, "?") && !strings.Contains(afterHost, "&") {
if strings.HasPrefix(afterHost, ":") && !strings.ContainsAny(afterHost[1:], "0123456789@") {
lowerParam := strings.ToLower(paramType)
lowerTaint := strings.ToLower(taint)
if isScalarNonStringType(paramType) || strings.Contains(lowerParam, "int") || strings.Contains(lowerParam, "number") || strings.Contains(lowerParam, "float") || (paramType == "" && strings.Contains(lowerTaint, "port")) {
after := expr[idx+len(taint):]
for len(after) > 0 {
c := after[0]
if c == 125 || c == 34 || c == 39 || c == 41 || c == 96 || c == 32 || c == 9 {
after = after[1:]
continue
}
break
}
if strings.HasPrefix(after, "/") {
return true
}
if strings.Contains(after, "/") {
return true
}
}
}
return false
}
return true
}

func ssrfRedirectDisabled(s string) bool {
lower := strings.ToLower(s)
if strings.Contains(lower, "allow_redirects=false") || strings.Contains(lower, "follow_redirects=false") || strings.Contains(lower, "maxredirects: 0") || strings.Contains(lower, "maxredirects:0") || strings.Contains(lower, "maxredirections: 0") || strings.Contains(lower, "redirects(0)") {
return true
}
if strings.Contains(lower, "redirect:") && (strings.Contains(lower, "error") || strings.Contains(lower, "manual")) {
return true
}
if strings.Contains(lower, "redirect: false") || strings.Contains(lower, "followredirect: false") {
return true
}
return false
}

func ssrfContainsQuotedSlash(s string) bool {
for i := 0; i < len(s); i++ {
c := s[i]
if c == 34 || c == 39 || c == 96 {
if i+1 < len(s) && s[i+1] == 47 {
return true
}
}
}
return false
}

func ssrfIsRelativeExpr(expr string, taint string) bool {
if taint == "" {
return false
}
idx := strings.Index(expr, taint)
if idx < 0 {
return false
}
prefix := expr[:idx]
if strings.Contains(prefix, "://") {
return false
}
trimmed := strings.TrimSpace(prefix)
for len(trimmed) > 0 {
c := trimmed[0]
if c == 34 || c == 39 || c == 96 || c == 102 || c == 32 || c == 9 {
trimmed = trimmed[1:]
continue
}
break
}
if strings.HasPrefix(trimmed, "/") {
return true
}
if ssrfContainsQuotedSlash(prefix) {
return true
}
return false
}

func ssrfHasFixedBase(sinkExpanded string, assignments map[string]string, consts map[string]string) bool {
if ssrfBaseRe.MatchString(sinkExpanded) {
return true
}
for _, mm := range ssrfRecvRe.FindAllStringSubmatch(sinkExpanded, -1) {
recv := mm[1]
if rhs, ok := assignments[recv]; ok {
expanded := ssrfExpandConsts(rhs, consts)
if ssrfBaseRe.MatchString(expanded) {
return true
}
}
}
return false
}

func ssrfIsTrustedUpstream(sinkText string, assignments map[string]string, consts map[string]string, taint string) bool {
if strings.Contains(sinkText, ".json(") {
for _, mm := range ssrfJSONRe.FindAllStringSubmatch(sinkText, -1) {
base := mm[1]
if rhs, ok := assignments[base]; ok {
exp := ssrfExpandConsts(rhs, consts)
if ssrfFixedHostLiteral(exp) {
return true
}
if ssrfIsFixedHostExpr(exp, taint, "") {
return true
}
}
}
}
var check func(string, int, map[string]bool) bool
check = func(name string, depth int, seen map[string]bool) bool {
if depth > 4 || seen[name] {
return false
}
seen[name] = true
rhs, ok := assignments[name]
if !ok {
return false
}
exp := ssrfExpandConsts(rhs, consts)
if strings.Contains(exp, ".json(") || strings.Contains(exp, ".json") {
mm := ssrfJSONRe.FindStringSubmatch(exp)
if mm != nil {
base := mm[1]
if brhs, ok2 := assignments[base]; ok2 {
bexp := ssrfExpandConsts(brhs, consts)
if ssrfFixedHostLiteral(bexp) {
return true
}
if ssrfIsFixedHostExpr(bexp, taint, "") {
return true
}
}
}
if ssrfFixedHostLiteral(exp) {
return true
}
}
for _, id := range ssrfIdents(rhs) {
if id == name || id == taint {
continue
}
if check(id, depth+1, seen) {
return true
}
}
return false
}
for _, id := range ssrfIdents(sinkText) {
seen := make(map[string]bool)
if check(id, 0, seen) {
return true
}
}
return false
}

func ssrfExtractFunctionBody(text string, name string) string {
lines := strings.Split(text, string([]byte{10}))
for i, line := range lines {
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "def "+name+"(") || strings.HasPrefix(trimmed, "async def "+name+"(") {
var sb strings.Builder
sb.WriteString(line)
sb.WriteString(string([]byte{10}))
baseIndent := 0
for baseIndent < len(line) && (line[baseIndent] == 32 || line[baseIndent] == 9) {
baseIndent++
}
for j := i + 1; j < len(lines) && j < i+120; j++ {
l := lines[j]
if strings.TrimSpace(l) == "" {
sb.WriteString(l)
sb.WriteString(string([]byte{10}))
continue
}
indent := 0
for indent < len(l) && (l[indent] == 32 || l[indent] == 9) {
indent++
}
if indent <= baseIndent {
break
}
sb.WriteString(l)
sb.WriteString(string([]byte{10}))
}
return sb.String()
}
}
idx := -1
patterns := []string{"function " + name + "(", "async function " + name + "(", "const " + name + " =", "let " + name + " =", "var " + name + " ="}
for _, p := range patterns {
if i := strings.Index(text, p); i >= 0 {
idx = i
break
}
}
if idx < 0 {
return ""
}
rest := text[idx:]
brace := strings.Index(rest, "{")
if brace < 0 {
if len(rest) > 6000 {
return rest[:6000]
}
return rest
}
depth := 0
for i := brace; i < len(rest); i++ {
if rest[i] == 123 {
depth++
}
if rest[i] == 125 {
depth--
if depth == 0 {
return rest[:i+1]
}
}
if i > 8000 {
break
}
}
if len(rest) > 6000 {
return rest[:6000]
}
return rest
}

func ssrfHelperStrong(text string, name string) bool {
body := ssrfExtractFunctionBody(text, name)
if body == "" {
return false
}
combined := body
for _, id := range ssrfIdents(body) {
if id == name {
continue
}
if sub := ssrfExtractFunctionBody(text, id); sub != "" {
combined += string([]byte{10}) + sub
}
}
lower := strings.ToLower(combined)
hasParse := strings.Contains(lower, "new url(") || strings.Contains(lower, "urlparse") || strings.Contains(lower, "urlsplit")
hasProtocol := strings.Contains(combined, "http:") && strings.Contains(combined, "https:")
if !hasProtocol {
hasProtocol = strings.Contains(lower, "protocol") && strings.Contains(lower, "http") && strings.Contains(lower, "https")
}
markers := []string{"10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "127.0.0.1", "::1", "169.254.", "is_private", "isprivate", "is_loopback", "is_link_local", "is_reserved", "is_global", "loopback", "link-local", "link_local"}
count := 0
for _, mk := range markers {
if strings.Contains(lower, mk) {
count++
}
}
hasPrivate := count >= 2
hasDNS := strings.Contains(lower, "lookup(") || strings.Contains(lower, "gethostbyname") || strings.Contains(lower, "getaddrinfo") || strings.Contains(lower, "dns.lookup") || (strings.Contains(lower, "lookup") && strings.Contains(lower, "hostname"))
hasThrow := strings.Contains(lower, "throw") || strings.Contains(lower, "raise") || strings.Contains(lower, "reject")
return hasParse && hasProtocol && hasPrivate && hasDNS && hasThrow
}

func ssrfIsCustomGuarded(sinkText string, assignments map[string]string, fullText string, lines []string, sinkStart int, taint string) bool {
candidates := make(map[string]bool)
for _, id := range ssrfIdents(sinkText) {
if rhs, ok := assignments[id]; ok {
for _, mm := range ssrfCallRe.FindAllStringSubmatch(rhs, -1) {
candidates[mm[1]] = true
}
}
}
for _, mm := range ssrfCallRe.FindAllStringSubmatch(sinkText, -1) {
candidates[mm[1]] = true
}
start := sinkStart - 21
if start < 1 {
start = 1
}
for i := start; i < sinkStart && i <= len(lines); i++ {
for _, mm := range ssrfCallRe.FindAllStringSubmatch(lines[i-1], -1) {
candidates[mm[1]] = true
}
}
for name := range candidates {
switch name {
case "fetch", "get", "post", "put", "delete", "request", "client", "axios", "encodeURIComponent", "String", "new", "await", "if", "for", "while", "return":
continue
}
if !ssrfHelperStrong(fullText, name) {
continue
}
invoked := false
for _, id := range ssrfIdents(sinkText) {
if rhs, ok := assignments[id]; ok && strings.Contains(rhs, name+"(") {
invoked = true
}
}
if strings.Contains(sinkText, name+"(") {
invoked = true
}
for i := start; i < sinkStart && i <= len(lines); i++ {
line := lines[i-1]
if !strings.Contains(line, name+"(") {
continue
}
if taint != "" && strings.Contains(line, taint) {
invoked = true
}
for _, id := range ssrfIdents(sinkText) {
if strings.Contains(line, id) {
invoked = true
}
}
}
if invoked {
return true
}
}
return false
}

func isSafeSSRFContext(m opengrep.SinkMatch, paramType string, ruleID string) bool {
data, ok := readTransportFileByScan(m.Span.Path)
if !ok || len(data) == 0 {
return false
}
text := string(data)
lines := strings.Split(text, string([]byte{10}))
sinkText, sinkStart := ssrfSinkText(m, lines)
if strings.TrimSpace(sinkText) == "" {
return false
}
assignments, consts := ssrfCollect(lines)
expandedSink := ssrfExpandConsts(sinkText, consts)
redirectDisabled := ssrfRedirectDisabled(expandedSink)
taint := m.TaintedParameter
if ssrfIsCustomGuarded(sinkText, assignments, text, lines, sinkStart, taint) {
if ruleID == ssrfRedirectBypass && !redirectDisabled {
return false
}
return true
}
if ssrfIsTrustedUpstream(sinkText, assignments, consts, taint) {
return true
}
candidates := []string{expandedSink}
seenCand := make(map[string]bool)
for _, id := range ssrfIdents(sinkText) {
rhs, ok := assignments[id]
if !ok {
continue
}
exp := ssrfExpandConsts(rhs, consts)
if !seenCand[exp] {
candidates = append(candidates, exp)
seenCand[exp] = true
}
for _, id2 := range ssrfIdents(rhs) {
rhs2, ok2 := assignments[id2]
if !ok2 {
continue
}
combined := exp
re := regexp.MustCompile(`\b` + regexp.QuoteMeta(id2) + `\b`)
combined = re.ReplaceAllLiteralString(combined, ssrfExpandConsts(rhs2, consts))
if !seenCand[combined] {
candidates = append(candidates, combined)
seenCand[combined] = true
}
}
}
for _, cand := range candidates {
if ssrfIsFixedHostExpr(cand, taint, paramType) {
return true
}
}
if ssrfHasFixedBase(expandedSink, assignments, consts) {
for _, cand := range candidates {
if ssrfIsRelativeExpr(cand, taint) {
return true
}
}
}
return false
}
