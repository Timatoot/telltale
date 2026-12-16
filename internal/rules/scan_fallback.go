package rules
import (
 "fmt"
 "os"
 "path/filepath"
 "regexp"
 "slices"
 "strings"
 "github.com/Timatoot/telltale/internal/model"
)
func scanDirForLocation(locPath string) (string, string, string, bool) {
 if locPath == "" {
  return "", "", "", false
 }
 if data, err := os.ReadFile(locPath); err == nil {
  return filepath.Dir(locPath), locPath, string(data), true
 }
 norm := filepath.ToSlash(locPath)
 base := filepath.Base(locPath)
 for _, a := range os.Args[1:] {
  if strings.HasPrefix(a, "-") {
   continue
  }
  info, err := os.Stat(a)
  if err != nil || !info.IsDir() {
   continue
  }
  cand := filepath.Join(a, locPath)
  if data, err := os.ReadFile(cand); err == nil {
   return filepath.Dir(cand), cand, string(data), true
  }
  var foundPath string
  var foundData []byte
  _ = filepath.WalkDir(a, func(path string, d os.DirEntry, err error) error {
   if err != nil {
    return nil
   }
   if d.IsDir() {
    if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
     return filepath.SkipDir
    }
    return nil
   }
   slash := filepath.ToSlash(path)
   if strings.HasSuffix(slash, norm) || (!strings.Contains(norm, "/") && filepath.Base(path) == base) {
    if b, e := os.ReadFile(path); e == nil {
     foundPath = path
     foundData = b
     return fmt.Errorf("found")
    }
   }
   return nil
  })
  if foundPath != "" {
   return filepath.Dir(foundPath), foundPath, string(foundData), true
  }
 }
 return "", "", "", false
}
func listSiblingScanFiles(dir string) map[string]string {
 out := make(map[string]string)
 entries, err := os.ReadDir(dir)
 if err != nil {
  return out
 }
 for _, e := range entries {
  if e.IsDir() {
   continue
  }
  lower := strings.ToLower(e.Name())
  if !(strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".tsx") || strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".jsx") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs")) {
   continue
  }
  p := filepath.Join(dir, e.Name())
  if data, err := os.ReadFile(p); err == nil {
   out[p] = string(data)
  }
 }
 return out
}
func extractLiteralsJoined(content string) string {
 type lit struct {
  idx int
  text string
 }
 var lits []lit
 add := func(re *regexp.Regexp, group int) {
  for _, m := range re.FindAllStringSubmatchIndex(content, -1) {
   if group*2+1 < len(m) && m[group*2] >= 0 {
    lits = append(lits, lit{m[group*2], content[m[group*2]:m[group*2+1]]})
   }
  }
 }
 add(regexp.MustCompile(`(?s)"""(.*?)"""`), 1)
 add(regexp.MustCompile(`"((?:\\.|[^"\\])*)"`), 1)
 add(regexp.MustCompile(`'((?:\\.|[^'\\])*)'`), 1)
 add(regexp.MustCompile("`([^`]*)`"), 1)
 slices.SortFunc(lits, func(a, b lit) int { return a.idx - b.idx })
 var sb strings.Builder
 tmpl := regexp.MustCompile(`\$\{[^}]*\}`)
 for _, l := range lits {
  t := tmpl.ReplaceAllString(l.text, " ")
  sb.WriteString(t)
  sb.WriteString(" ")
 }
 return sb.String()
}
func resolvedPoisonValues(t model.ToolFact) []string {
 if t.SourceLocation == nil {
  return nil
 }
 dir, toolPath, toolContent, ok := scanDirForLocation(t.SourceLocation.Path)
 if !ok {
  return nil
 }
 files := listSiblingScanFiles(dir)
 if len(files) == 0 {
  files = map[string]string{toolPath: toolContent}
 }
 paths := make([]string, 0, len(files))
 for p := range files {
  paths = append(paths, p)
 }
 slices.Sort(paths)
 var out []string
 for _, p := range paths {
  isTool := filepath.Base(p) == filepath.Base(toolPath)
  if !isTool {
   base := filepath.Base(p)
   noExt := strings.TrimSuffix(base, filepath.Ext(base))
   if !strings.Contains(toolContent, noExt) {
    continue
   }
  }
  joined := extractLiteralsJoined(files[p])
  if strings.TrimSpace(joined) != "" {
   out = append(out, joined)
  }
 }
 return out
}
func reachableScanFiles(dir string, toolPath string, files map[string]string) map[string]string {
 visited := make(map[string]string)
 toolKey := toolPath
 if _, ok := files[toolKey]; !ok {
  for p := range files {
   if filepath.Base(p) == filepath.Base(toolPath) {
    toolKey = p
    break
   }
  }
 }
 if _, ok := files[toolKey]; !ok {
  return visited
 }
 queue := []string{toolKey}
 pyFrom := regexp.MustCompile(`(?m)^\s*from\s+([A-Za-z_][\w\.]*)\s+import\b`)
 pyImport := regexp.MustCompile(`(?m)^\s*import\s+([A-Za-z_][\w\.]*)`)
 tsImport := regexp.MustCompile(`(?:from\s+|import\s+|require\(\s*)["']([^"']+)["']`)
 for len(queue) > 0 {
  cur := queue[0]
  queue = queue[1:]
  if _, seen := visited[cur]; seen {
   continue
  }
  content := files[cur]
  visited[cur] = content
  curDir := filepath.Dir(cur)
  if strings.HasSuffix(strings.ToLower(cur), ".py") {
   var mods []string
   for _, m := range pyFrom.FindAllStringSubmatch(content, -1) {
    mods = append(mods, m[1])
   }
   for _, m := range pyImport.FindAllStringSubmatch(content, -1) {
    mods = append(mods, m[1])
   }
   for _, mod := range mods {
    parts := strings.Split(mod, ".")
    last := parts[len(parts)-1]
    for p := range files {
     if filepath.Base(p) == last + ".py" {
      queue = append(queue, p)
     }
    }
    cand := filepath.Join(curDir, filepath.Join(parts...) + ".py")
    if _, ok := files[cand]; ok {
     queue = append(queue, cand)
    }
   }
  } else {
   for _, m := range tsImport.FindAllStringSubmatch(content, -1) {
    spec := m[1]
    if !strings.HasPrefix(spec, ".") {
     continue
    }
    joined := filepath.Join(curDir, spec)
    baseNoExt := strings.TrimSuffix(joined, filepath.Ext(joined))
    for _, e := range []string{".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"} {
     cand := baseNoExt + e
     if _, ok := files[cand]; ok {
      queue = append(queue, cand)
     }
    }
    if _, ok := files[joined]; ok {
     queue = append(queue, joined)
    }
    base := filepath.Base(baseNoExt)
    for p := range files {
     pb := filepath.Base(p)
     if strings.TrimSuffix(pb, filepath.Ext(pb)) == base {
      queue = append(queue, p)
     }
    }
   }
  }
 }
 return visited
}
func scanSinkCategories(content string) map[string]string {
 cats := make(map[string]string)
 add := func(cat, label, pat string) {
  if _, ok := cats[cat]; ok {
   return
  }
  if regexp.MustCompile(pat).MatchString(content) {
   cats[cat] = label
  }
 }
 add("fs_write", "writeFile", `\bwriteFile(?:Sync)?\s*\(`)
 add("fs_write", "appendFile", `\bappendFile(?:Sync)?\s*\(`)
 add("fs_write", "write_text", `\bwrite_text\s*\(`)
 add("fs_write", "open_write", `\bopen\s*\([^)]*["'][wa]`)
 add("db_mutating", "sqlite_execute", `(?is)\.execute(?:many|script)?\s*\(\s*["']\s*(?:DELETE|UPDATE|INSERT|DROP|REPLACE|TRUNCATE)\b`)
 add("network_mutating", "http_request_mutating", `(?i)\.request\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']`)
 add("network_mutating", "http_mutating", `\b(?:requests|httpx|axios)\.(?:post|put|patch|delete)\s*\(`)
 add("network", "fetch", `\bfetch\s*\(`)
 add("network", "requests", `\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request)\s*\(`)
 add("network", "http_client", `http\.client\.(?:HTTPConnection|HTTPSConnection)\s*\(`)
 add("network", "axios", `\baxios\.(?:get|post|put|patch|delete|head|options|request|create)\s*\(`)
 if m := regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(`).FindStringSubmatch(content); m != nil {
  inst := regexp.QuoteMeta(m[1])
  add("network", "axios_instance", `\b` + inst + `\.(?:get|post|put|patch|delete|head|options|request)\s*\(`)
 }
 return cats
}
func (r *Result) evalContractByScan(t model.ToolFact, verify bool) {
 if t.SourceLocation == nil {
  return
 }
 a := t.Annotations
 needReadOnly := a.ReadOnlyHint != nil && *a.ReadOnlyHint
 needDestructive := a.DestructiveHint != nil && !*a.DestructiveHint
 needOpenWorld := a.OpenWorldHint != nil && !*a.OpenWorldHint
 if !needReadOnly && !needDestructive && !needOpenWorld {
  return
 }
 dir, toolPath, _, ok := scanDirForLocation(t.SourceLocation.Path)
 if !ok {
  return
 }
 files := listSiblingScanFiles(dir)
 if len(files) == 0 {
  return
 }
 reachable := reachableScanFiles(dir, toolPath, files)
 if len(reachable) == 0 {
  return
 }
 cats := make(map[string]string)
 paths := make([]string, 0, len(reachable))
 for p := range reachable {
  paths = append(paths, p)
 }
 slices.Sort(paths)
 for _, p := range paths {
  for cat, label := range scanSinkCategories(reachable[p]) {
   if _, exists := cats[cat]; !exists {
    cats[cat] = label
   }
  }
 }
 emit := func(ruleID, key, value, category, callee string) {
  for _, f := range r.Findings {
   if f.ToolID == t.ToolID && f.ID == ruleID {
    return
   }
  }
  fp := model.ContractFingerprint(ruleID, t.SourceLocation.Path, t.Name, key, category, callee, 1)
  f := staticFinding(ruleID, t.ToolID, t.SourceLocation, fp, model.EvidenceItem{Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: key + "=" + value}, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: category, RedactedExcerpt: callee})
  if verify && ruleID == openWorld {
   f.DynamicStatus = model.NotApplicable
  }
  r.Findings = append(r.Findings, f)
  if ruleID != openWorld {
   r.addHypothesis(f, "", "")
  }
 }
 pick := func(list ...string) (string, string) {
  for _, c := range list {
   if v, ok := cats[c]; ok {
    return c, v
   }
  }
  return "", ""
 }
 if needReadOnly {
  if cat, callee := pick("db_mutating", "fs_write", "network_mutating"); cat != "" {
   emit(readOnly, "readOnlyHint", "true", cat, callee)
  }
 }
 if needDestructive {
  if cat, callee := pick("db_mutating"); cat != "" {
   emit(destructive, "destructiveHint", "false", cat, callee)
  }
 }
 if needOpenWorld {
  if cat, callee := pick("network", "network_mutating"); cat != "" {
   emit(openWorld, "openWorldHint", "false", cat, callee)
  }
 }
}
