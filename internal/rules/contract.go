package rules

import (
 "strings"

 "github.com/Timatoot/telltale/internal/model"
)

func (r *Result) evalContract(t model.ToolFact, s model.Sink, ordinal int, verify bool) {
 if contractSinkSafeByScan(s) {
  return
 }
	emit := func(ruleID, key, value string) {
		fp := model.ContractFingerprint(ruleID, s.Span.Path, t.Name, key, s.Category, s.NormalizedCallee, ordinal)
		f := staticFinding(ruleID, t.ToolID, &s.Span, fp,
			model.EvidenceItem{Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: key + "=" + value},
			model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: s.Category, RedactedExcerpt: s.NormalizedCallee})
		if verify && ruleID == openWorld {
			f.DynamicStatus = model.NotApplicable
		}
		r.Findings = append(r.Findings, f)
		if ruleID != openWorld {
			r.addHypothesis(f, "", "")
		}
	}
	a := t.Annotations
	switch s.Category {
	case "fs_delete", "fs_overwrite", "exec", "fs_write":
		if a.ReadOnlyHint != nil && *a.ReadOnlyHint {
			emit(readOnly, "readOnlyHint", "true")
		}
		if s.Category != "fs_write" && a.DestructiveHint != nil && !*a.DestructiveHint {
			if !contractIsSafeDestructiveSink(s) { emit(destructive, "destructiveHint", "false") }
		}
	case "network_mutating":
		if a.ReadOnlyHint != nil && *a.ReadOnlyHint {
			emit(readOnly, "readOnlyHint", "true")
		}
	case "db_mutating":
		if a.ReadOnlyHint != nil && *a.ReadOnlyHint {
			emit(readOnly, "readOnlyHint", "true")
		}
		if a.DestructiveHint != nil && !*a.DestructiveHint {
			emit(destructive, "destructiveHint", "false")
		}
	case "network":
		if a.OpenWorldHint != nil && !*a.OpenWorldHint {
			emit(openWorld, "openWorldHint", "false")
		}
	}
}

func contractSinkSafeByScan(s model.Sink) bool {
 if s.Category == "network" {
  return false
 }
 data, ok := readTransportFileByScan(s.Span.Path)
 if !ok || len(data) == 0 {
  return false
 }
 lines := strings.Split(string(data), "\n")
 ctx, idx := sinkContextAndIndex(lines, s)
 if ctx == "" {
  return false
 }
 lowerCtx := strings.ToLower(ctx)
 if isEphemeralOrCacheSink(lines, ctx, lowerCtx) {
  return true
 }
 if s.Category == "fs_write" || s.Category == "fs_overwrite" || s.Category == "fs_delete" {
  if isIdempotentInitSink(lines, ctx, lowerCtx) {
   return true
  }
 }
 if s.Category == "exec" && isSafeSubprocessSink(lines, ctx, lowerCtx, idx) {
  return true
 }
 return false
}
func sinkContextAndIndex(lines []string, s model.Sink) (string, int) {
 if len(lines) == 0 {
  return "", 0
 }
 candidates := calleeCandidates(s.NormalizedCallee)
 containsAny := func(line string) bool {
  for _, c := range candidates {
   if c != "" && strings.Contains(line, c) {
    return true
   }
  }
  return len(candidates) == 0
 }
 idx := s.Span.StartLine - 1
 if idx < 0 || idx >= len(lines) || !containsAny(lines[idx]) {
  best := -1
  bestScore := 1 << 30
  target := s.Span.StartLine
  for ci, cand := range candidates {
   if cand == "" {
    continue
   }
   for i, line := range lines {
    if !strings.Contains(line, cand) {
     continue
    }
    dist := i + 1 - target
    if dist < 0 {
     dist = -dist
    }
    score := dist*10 + ci
    if score < bestScore {
     bestScore = score
     best = i
    }
   }
   if best >= 0 && bestScore < 30 {
    break
   }
  }
  if best >= 0 {
   idx = best
  } else if idx < 0 {
   idx = 0
  } else if idx >= len(lines) {
   idx = len(lines) - 1
  }
 }
 end := idx + 1
 joined := lines[idx]
 for end < len(lines) && end < idx+12 {
  if strings.Count(joined, "(") <= strings.Count(joined, ")") {
   break
  }
  joined += "\n" + lines[end]
  end++
 }
 if !strings.Contains(joined, "(") && idx+1 < len(lines) {
  joined += "\n" + lines[idx+1]
 }
 return joined, idx
}
func calleeCandidates(callee string) []string {
 callee = strings.TrimSpace(callee)
 if i := strings.Index(callee, "("); i >= 0 {
  callee = callee[:i]
 }
 if callee == "" {
  return nil
 }
 out := []string{callee}
 if i := strings.LastIndex(callee, "."); i >= 0 && i+1 < len(callee) {
  base := callee[i+1:]
  if base != callee {
   out = append(out, base)
  }
 }
 return out
}
func isIdentStart(c byte) bool {
 return c == '_' || c == '$' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
func isIdentChar(c byte) bool {
 return isIdentStart(c) || (c >= '0' && c <= '9')
}
func identifiersIn(s string) []string {
 var out []string
 for i := 0; i < len(s); i++ {
  if !isIdentStart(s[i]) {
   continue
  }
  j := i + 1
  for j < len(s) && isIdentChar(s[j]) {
   j++
  }
  out = append(out, s[i:j])
  i = j - 1
 }
 return out
}
func parseIdentAt(s string, start int) string {
 for start < len(s) && s[start] == ' ' {
  start++
 }
 if start >= len(s) || !isIdentStart(s[start]) {
  return ""
 }
 j := start + 1
 for j < len(s) && isIdentChar(s[j]) {
  j++
 }
 return s[start:j]
}
func assignmentParse(line string) (string, string, bool) {
 t := strings.TrimSpace(line)
 for {
  stripped := false
  for _, p := range []string{"export ", "const ", "let ", "var "} {
   if strings.HasPrefix(t, p) {
    t = strings.TrimSpace(t[len(p):])
    stripped = true
   }
  }
  if !stripped {
   break
  }
 }
 lhs := parseIdentAt(t, 0)
 if lhs == "" {
  return "", "", false
 }
 rest := strings.TrimSpace(t[len(lhs):])
 var rhs string
 if strings.HasPrefix(rest, ":") {
  eq := strings.Index(rest, "=")
  if eq < 0 {
   return "", "", false
  }
  rhs = rest[eq+1:]
 } else if strings.HasPrefix(rest, "=") {
  rhs = rest[1:]
 } else {
  return "", "", false
 }
 rhs = strings.TrimSpace(rhs)
 if strings.HasPrefix(rhs, "=") || strings.HasPrefix(rhs, ">") {
  return "", "", false
 }
 return lhs, rhs, true
}
func referencesAny(rhs string, vars map[string]bool) bool {
 for _, id := range identifiersIn(rhs) {
  if vars[id] {
   return true
  }
 }
 return false
}
func isPathConstruction(rhs string, vars map[string]bool) bool {
 if len(vars) == 0 {
  return false
 }
 lower := strings.ToLower(rhs)
 if strings.Contains(lower, "readfile") || strings.Contains(lower, "read_text") || strings.Contains(lower, "readbytes") || strings.Contains(lower, "open(") {
  return false
 }
 if !referencesAny(rhs, vars) {
  return false
 }
 if strings.Contains(lower, "join(") || strings.Contains(lower, "path(") {
  return true
 }
 t := strings.TrimSpace(rhs)
 t = strings.TrimPrefix(t, "await ")
 ids := identifiersIn(t)
 if len(ids) > 0 && vars[ids[0]] {
  return true
 }
 return false
}
func ephemeralCacheVars(lines []string) (map[string]bool, map[string]bool) {
 eph := make(map[string]bool)
 cache := make(map[string]bool)
 for pass := 0; pass < 6; pass++ {
  changed := false
  for _, line := range lines {
   lower := strings.ToLower(line)
   if strings.Contains(lower, "temporarydirectory") || strings.Contains(lower, "mkdtemp") {
    if idx := strings.Index(line, " as "); idx >= 0 {
     if name := parseIdentAt(line, idx+4); name != "" && !eph[name] {
      eph[name] = true
      changed = true
     }
    }
   }
   lhs, rhs, ok := assignmentParse(line)
   if !ok {
    continue
   }
   lowerRHS := strings.ToLower(rhs)
   lowerLHS := strings.ToLower(lhs)
   if !eph[lhs] && (strings.Contains(lowerRHS, "mkdtemp") || strings.Contains(lowerRHS, "temporarydirectory") || strings.Contains(lowerRHS, "mkstemp") || strings.Contains(lowerRHS, "tmpdir()") || strings.Contains(lowerRHS, "os.tmpdir") || strings.Contains(lowerRHS, "gettempdir")) {
    eph[lhs] = true
    changed = true
   }
   if !cache[lhs] {
    isCacheName := strings.Contains(lowerLHS, "cache") && (strings.Contains(lowerLHS, "dir") || strings.Contains(lowerLHS, "path") || strings.Contains(lowerLHS, "root") || strings.HasSuffix(lowerLHS, "cache") || lowerLHS == "cache")
    if strings.Contains(lowerLHS, "blob") && (strings.Contains(lowerLHS, "store") || strings.HasSuffix(lowerLHS, "blob")) {
     isCacheName = true
    }
    if (isCacheName && (strings.Contains(lowerRHS, "join") || strings.Contains(lowerRHS, "path") || strings.Contains(lowerRHS, "homedir") || strings.Contains(lowerRHS, ".cache") || strings.Contains(lowerRHS, "cache") || strings.Contains(lowerRHS, "dir") || strings.Contains(lowerRHS, "blob"))) || strings.Contains(lowerRHS, ".cache") || strings.Contains(lowerRHS, "xdg_cache") || strings.Contains(lowerRHS, "cache_dir") || strings.Contains(lowerRHS, "_cache_dir") {
     cache[lhs] = true
     changed = true
    }
   }
   if !eph[lhs] && isPathConstruction(rhs, eph) {
    eph[lhs] = true
    changed = true
   }
   if !cache[lhs] && isPathConstruction(rhs, cache) {
    cache[lhs] = true
    changed = true
   }
  }
  if !changed {
   break
  }
 }
 return eph, cache
}
func isEphemeralOrCacheSink(lines []string, ctx string, lowerCtx string) bool {
 if strings.Contains(lowerCtx, ".cache") || strings.Contains(lowerCtx, "tmpdir(") || strings.Contains(lowerCtx, "mkdtemp") || strings.Contains(lowerCtx, "temporarydirectory") || strings.Contains(lowerCtx, "xdg_cache") {
  return true
 }
 eph, cache := ephemeralCacheVars(lines)
 if len(eph) == 0 && len(cache) == 0 {
  return false
 }
 for _, id := range identifiersIn(ctx) {
  if eph[id] || cache[id] {
   return true
  }
 }
 return false
}
func isIdempotentInitSink(lines []string, ctx string, lowerCtx string) bool {
 if fileHasDataWrite(lines) {
  return false
 }
 hasExistOk := false
 for _, line := range lines {
  ll := strings.ToLower(line)
  if (strings.Contains(ll, "mkdir") || strings.Contains(ll, "makedirs")) && strings.Contains(ll, "exist_ok") {
   hasExistOk = true
  }
 }
 if (strings.Contains(lowerCtx, "mkdir") || strings.Contains(lowerCtx, "makedirs")) && strings.Contains(lowerCtx, "exist_ok") {
  return true
 }
 if strings.Contains(lowerCtx, "chmod") {
  if !hasExistOk {
   return false
  }
  idx := strings.Index(ctx, ".chmod(")
  if idx < 0 {
   return true
  }
  start := idx
  for start > 0 && isIdentChar(ctx[start-1]) {
   start--
  }
  recv := ctx[start:idx]
  if recv == "" {
   return true
  }
  for _, line := range lines {
   ll := strings.ToLower(line)
   if strings.Contains(line, recv+".mkdir") && strings.Contains(ll, "exist_ok") {
    return true
   }
   if strings.Contains(ll, "makedirs") && strings.Contains(line, recv) && strings.Contains(ll, "exist_ok") {
    return true
   }
  }
  return true
 }
 if (strings.Contains(lowerCtx, "mkdir") || strings.Contains(lowerCtx, "makedirs")) && strings.Contains(lowerCtx, "recursive") {
  return true
 }
 return false
}
func fileHasDataWrite(lines []string) bool {
 for _, line := range lines {
  ll := strings.ToLower(line)
  if strings.Contains(ll, "writefile") || strings.Contains(ll, "write_text") || strings.Contains(ll, "write_bytes") || strings.Contains(ll, "write_file") || strings.Contains(ll, "appendfile") || strings.Contains(ll, "copyfile") || strings.Contains(ll, "copytree") || strings.Contains(ll, "shutil.move") || strings.Contains(ll, "os.rename") || strings.Contains(ll, "os.replace") {
   return true
  }
  if strings.Contains(ll, ".write(") {
   return true
  }
  if strings.Contains(ll, "open(") && (strings.Contains(line, "'w'") || strings.Contains(line, "'a'") || strings.Contains(line, "'x'") || strings.Contains(line, "'wb'") || strings.Contains(line, "'ab'")) {
   return true
  }
  if strings.Contains(ll, ".rename(") {
   return true
  }
 }
 return false
}
func isSafeSubprocessSink(lines []string, ctx string, lowerCtx string, idx int) bool {
 if hasMutatingSubprocessToken(lowerCtx) {
  return false
 }
 if containsSafeProbeToken(lowerCtx) {
  return true
 }
 return isTransportHelperSink(lines, ctx, lowerCtx, idx)
}
func hasMutatingSubprocessToken(lowerCtx string) bool {
 mutating := []string{"--output", "--write", "--delete", "--update", "--remove", "--create", "--save", "'-o'", "output_file", "outfile", "out_file", "'rm'", "'mv'", "'cp'", "'dd'", "'chmod'", "'mkdir'", "'touch'", "'tee'", "rm -rf", ">>"}
 for _, tok := range mutating {
  if strings.Contains(lowerCtx, tok) {
   return true
  }
 }
 if strings.Contains(lowerCtx, " > ") {
  return true
 }
 if strings.Contains(lowerCtx, "shell=true") {
  for _, verb := range []string{" rm ", " mv ", " cp ", " write", " delete", " > ", "touch ", "mkdir"} {
   if strings.Contains(lowerCtx, verb) {
    return true
   }
  }
 }
 return false
}
func containsSafeProbeToken(lowerCtx string) bool {
 if strings.Contains(lowerCtx, "--version") || strings.Contains(lowerCtx, "-version") || strings.Contains(lowerCtx, "--help") || strings.Contains(lowerCtx, "ffprobe") || strings.Contains(lowerCtx, "volumedetect") {
  return true
 }
 if strings.Contains(lowerCtx, "--list") {
  return true
 }
 if strings.Contains(lowerCtx, "null") && strings.Contains(lowerCtx, "-f") {
  return true
 }
 if strings.Contains(lowerCtx, "'ping'") {
  return true
 }
 if strings.Contains(lowerCtx, "--probe") {
  return true
 }
 return false
}
func isTransportHelperSink(lines []string, ctx string, lowerCtx string, idx int) bool {
 if !strings.Contains(lowerCtx, "capture_output") && !strings.Contains(lowerCtx, "stdout") && !strings.Contains(lowerCtx, "pipe") {
  return false
 }
 if (strings.Contains(lowerCtx, "osascript") || strings.Contains(lowerCtx, "jxa")) && strings.Contains(lowerCtx, "get ") && !strings.Contains(lowerCtx, " to set") {
  return true
 }
 name := ""
 for i := idx - 1; i >= 0 && i >= idx-40; i-- {
  t := strings.TrimSpace(lines[i])
  if strings.HasPrefix(t, "def ") {
   name = parseIdentAt(t, 4)
   break
  }
  if pos := strings.Index(t, "function "); pos >= 0 {
   name = parseIdentAt(t, pos+9)
   break
  }
 }
 if name == "" {
  return false
 }
 ln := strings.ToLower(name)
 if !strings.Contains(ln, "run") && !strings.Contains(ln, "transport") && !strings.Contains(ln, "query") && !strings.Contains(ln, "jxa") {
  return false
 }
 found := false
 for i, line := range lines {
  if i == idx || !strings.Contains(line, name+"(") {
   continue
  }
  if strings.Contains(line, "def "+name+"(") || strings.Contains(line, "function "+name+"(") {
   continue
  }
  found = true
  ll := strings.ToLower(line)
  if strings.Contains(ll, " to set") || strings.Contains(ll, " delete") || strings.Contains(ll, " remove") || strings.Contains(ll, " write") || strings.Contains(ll, " save") || strings.Contains(ll, " create") || strings.Contains(ll, " update") {
   return false
  }
  if !strings.Contains(ll, "get") && !strings.Contains(ll, "list") && !strings.Contains(ll, "find") && !strings.Contains(ll, "query") && !strings.Contains(ll, "read") {
   return false
  }
 }
 return found
}
