package rules

import (
  "strings"

  "github.com/Timatoot/telltale/internal/model"
)

var contractNL = string(rune(10))

func contractIsSafeDestructiveSink(s model.Sink) bool {
  if s.Category == "exec" {
    return contractIsSafeExecSink(s)
  }
  if s.Category == "fs_delete" || s.Category == "fs_overwrite" {
    return contractIsSafeFSDeleteOverwrite(s)
  }
  return false
}

func contractFileText(path string) string {
  if path == "" {
    return ""
  }
  if data, ok := readTransportFileByScan(path); ok {
    return string(data)
  }
  return ""
}

func contractSinkSlice(text string, s model.Sink) string {
  lines := strings.Split(text, contractNL)
  idx := s.Span.StartLine - 1
  if idx < 0 || idx >= len(lines) {
    return ""
  }
  line := lines[idx]
  if s.Span.StartColumn >= 1 && s.Span.StartColumn-1 < len(line) {
    line = line[s.Span.StartColumn-1:]
  }
  for strings.Count(line, "(") > strings.Count(line, ")") && idx+1 < len(lines) {
    idx++
    line += " " + strings.TrimSpace(lines[idx])
  }
  return line
}

func contractCallArgs(slice string) string {
  idx := strings.Index(slice, "(")
  if idx < 0 {
    return ""
  }
  return slice[idx+1:]
}

func contractSplitArgs(args string) []string {
  var parts []string
  depthParen := 0
  depthBracket := 0
  depthBrace := 0
  inSingle := false
  inDouble := false
  start := 0
  runes := []rune(args)
  for i, ch := range runes {
    if inSingle {
      if ch == 39 {
        inSingle = false
      }
      continue
    }
    if inDouble {
      if ch == 34 {
        inDouble = false
      }
      continue
    }
    switch ch {
    case 39:
      inSingle = true
    case 34:
      inDouble = true
    case '(':
      depthParen++
    case ')':
      if depthParen == 0 {
        parts = append(parts, strings.TrimSpace(string(runes[start:i])))
        return parts
      }
      depthParen--
    case '[':
      depthBracket++
    case ']':
      depthBracket--
    case '{':
      depthBrace++
    case '}':
      depthBrace--
    case ',':
      if depthParen == 0 && depthBracket == 0 && depthBrace == 0 {
        parts = append(parts, strings.TrimSpace(string(runes[start:i])))
        start = i + 1
      }
    }
  }
  parts = append(parts, strings.TrimSpace(string(runes[start:])))
  return parts
}

func contractFirstVar(expr string) string {
  expr = strings.TrimSpace(expr)
  if expr == "" {
    return ""
  }
  idents := contractIdentList(expr)
  if len(idents) == 0 {
    return ""
  }
  if expr == idents[0] {
    return idents[0]
  }
  return ""
}

func contractIdentList(s string) []string {
  var out []string
  cur := ""
  flush := func() {
    if cur != "" {
      out = append(out, cur)
      cur = ""
    }
  }
  for _, r := range s {
    if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (cur != "" && r >= '0' && r <= '9') {
      cur += string(r)
    } else {
      flush()
    }
  }
  flush()
  return out
}

func contractAssignmentRHSList(text string, varName string) []string {
  var out []string
  lines := strings.Split(text, contractNL)
  for _, line := range lines {
    t := strings.TrimSpace(line)
    for _, p := range []string{"const ", "let ", "var "} {
      if strings.HasPrefix(t, p) {
        t = strings.TrimSpace(t[len(p):])
        break
      }
    }
    if !strings.HasPrefix(t, varName) {
      continue
    }
    rest := strings.TrimSpace(t[len(varName):])
    if !strings.HasPrefix(rest, "=") {
      continue
    }
    if strings.HasPrefix(rest, "==") {
      continue
    }
    rhs := strings.TrimSpace(rest[1:])
    out = append(out, rhs)
  }
  return out
}

func contractVarIsTempDerived(text string, varName string, visited map[string]bool) bool {
  if varName == "" || visited[varName] {
    return false
  }
  visited[varName] = true
  lowerName := strings.ToLower(varName)
  if strings.Contains(lowerName, "tmp") || strings.Contains(lowerName, "temp") {
    return true
  }
  for _, rhs := range contractAssignmentRHSList(text, varName) {
    lowerRHS := strings.ToLower(rhs)
    if strings.Contains(lowerRHS, "mkdtemp") || strings.Contains(lowerRHS, "mkstemp") || strings.Contains(lowerRHS, "namedtemporaryfile") || strings.Contains(lowerRHS, "temporarydirectory") || strings.Contains(lowerRHS, "tempfile.") || strings.Contains(lowerRHS, ".tmp") || strings.Contains(lowerRHS, ".part") || strings.Contains(lowerRHS, "mktemp") {
      return true
    }
    for _, ident := range contractIdentList(rhs) {
      if ident == varName {
        continue
      }
      if contractVarIsTempDerived(text, ident, visited) {
        return true
      }
    }
  }
  return false
}

func contractVarIsCacheDerived(text string, varName string, visited map[string]bool) bool {
  if varName == "" || visited[varName] {
    return false
  }
  visited[varName] = true
  lowerName := strings.ToLower(varName)
  if strings.Contains(lowerName, "cache") || strings.Contains(lowerName, "blob") {
    return true
  }
  for _, rhs := range contractAssignmentRHSList(text, varName) {
    lowerRHS := strings.ToLower(rhs)
    if strings.Contains(lowerRHS, "cache") || strings.Contains(lowerRHS, "blob") || strings.Contains(lowerRHS, ".lock") {
      return true
    }
    for _, ident := range contractIdentList(rhs) {
      if ident == varName {
        continue
      }
      if contractVarIsCacheDerived(text, ident, visited) {
        return true
      }
    }
  }
  return false
}

func contractVarIsWxCreated(text string, varName string) bool {
  if varName == "" {
    return false
  }
  lines := strings.Split(text, contractNL)
  for _, line := range lines {
    if !strings.Contains(line, varName) {
      continue
    }
    lower := strings.ToLower(line)
    if !strings.Contains(lower, "open") && !strings.Contains(lower, "writefile") {
      continue
    }
    if strings.Contains(line, "wx") || strings.Contains(line, "'x'") {
      return true
    }
  }
  return false
}

func contractTokenSet(s string) map[string]bool {
  set := make(map[string]bool)
  var quoted []string
  inQuote := false
  var quoteChar rune
  start := 0
  runes := []rune(s)
  for i, r := range runes {
    if inQuote {
      if r == quoteChar {
        quoted = append(quoted, string(runes[start:i]))
        inQuote = false
      }
      continue
    }
    if r == 39 || r == 34 {
      inQuote = true
      quoteChar = r
      start = i + 1
    }
  }
  for _, q := range quoted {
    lower := strings.ToLower(q)
    set[lower] = true
    cur := ""
    flush := func() {
      if cur != "" {
        set[cur] = true
        cur = ""
      }
    }
    for _, r := range lower {
      if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
        cur += string(r)
      } else {
        flush()
      }
    }
    flush()
  }
  return set
}

func contractHasDestructiveToken(set map[string]bool) bool {
  for _, tok := range []string{"rm", "del", "delete", "remove", "rmdir", "erase", "overwrite", "truncate", "drop", "destroy", "purge", "unlink"} {
    if set[tok] {
      return true
    }
  }
  return false
}

func contractHasReadonlyToken(set map[string]bool) bool {
  for _, tok := range []string{"--version", "--help", "-h", "version", "help", "list", "search", "get", "show", "status", "query", "describe", "info", "view", "--list", "ls", "cat"} {
    if set[tok] {
      return true
    }
  }
  return false
}

func contractHelperCallSitesSafe(text string, s model.Sink) bool {
  lines := strings.Split(text, contractNL)
  sinkIdx := s.Span.StartLine - 1
  if sinkIdx < 0 || sinkIdx >= len(lines) {
    return false
  }
  helperName := ""
  defIdx := -1
  for i := sinkIdx; i >= 0; i-- {
    trimmed := strings.TrimSpace(lines[i])
    idents := contractIdentList(trimmed)
    if len(idents) < 2 {
      continue
    }
    if idents[0] == "def" {
      helperName = idents[1]
      defIdx = i
      break
    }
    if idents[0] == "async" && len(idents) >= 3 && idents[1] == "def" {
      helperName = idents[2]
      defIdx = i
      break
    }
    if idents[0] == "function" {
      helperName = idents[1]
      defIdx = i
      break
    }
    if (idents[0] == "const" || idents[0] == "let" || idents[0] == "var") && strings.Contains(trimmed, "=") {
      helperName = idents[1]
      defIdx = i
      break
    }
  }
  if helperName == "" || defIdx < 0 {
    return false
  }
  found := 0
  needle := helperName + "("
  for i, line := range lines {
    if i <= sinkIdx {
      continue
    }
    if i == defIdx {
      continue
    }
    if !strings.Contains(line, needle) {
      continue
    }
    trimmed := strings.TrimSpace(line)
    idents := contractIdentList(trimmed)
    if len(idents) >= 2 && idents[0] == "def" && idents[1] == helperName {
      continue
    }
    found++
    if strings.Contains(line, "shell=True") {
      return false
    }
    tokens := contractTokenSet(line)
    if contractHasDestructiveToken(tokens) {
      return false
    }
    if !contractHasReadonlyToken(tokens) {
      return false
    }
  }
  return found > 0
}

func contractIsSafeExecSink(s model.Sink) bool {
  text := contractFileText(s.Span.Path)
  if text == "" {
    return false
  }
  slice := contractSinkSlice(text, s)
  if slice == "" {
    return false
  }
  if strings.Contains(slice, "shell=True") || strings.Contains(slice, "shell = True") {
    return false
  }
  tokens := contractTokenSet(slice)
  if contractHasDestructiveToken(tokens) {
    return false
  }
  if contractHasReadonlyToken(tokens) {
    return true
  }
  argsStr := contractCallArgs(slice)
  parts := contractSplitArgs(argsStr)
  if len(parts) > 0 {
    firstVar := contractFirstVar(parts[0])
    if firstVar != "" {
      for _, rhs := range contractAssignmentRHSList(text, firstVar) {
        if strings.Contains(rhs, "shell=True") {
          continue
        }
        rtokens := contractTokenSet(rhs)
        if contractHasDestructiveToken(rtokens) {
          continue
        }
        if contractHasReadonlyToken(rtokens) {
          return true
        }
      }
    }
  }
  return contractHelperCallSitesSafe(text, s)
}

func contractIsSafeFSDeleteOverwrite(s model.Sink) bool {
  text := contractFileText(s.Span.Path)
  if text == "" {
    return false
  }
  slice := contractSinkSlice(text, s)
  if slice == "" {
    return false
  }
  lowerSlice := strings.ToLower(slice)
  if strings.Contains(slice, "wx") && (strings.Contains(lowerSlice, "open") || strings.Contains(lowerSlice, "writefile")) {
    return true
  }
  argsStr := contractCallArgs(slice)
  if argsStr == "" {
    return false
  }
  parts := contractSplitArgs(argsStr)
  if len(parts) == 0 {
    return false
  }
  firstExpr := parts[0]
  firstVar := contractFirstVar(firstExpr)
  isRename := strings.Contains(lowerSlice, "rename") || strings.Contains(lowerSlice, "replace") || strings.Contains(lowerSlice, "shutil.move") || strings.Contains(lowerSlice, "copy")
  if s.Category == "fs_overwrite" && isRename {
    if len(parts) < 2 {
      return false
    }
    sourceTemp := false
    if firstVar != "" && contractVarIsTempDerived(text, firstVar, make(map[string]bool)) {
      sourceTemp = true
    }
    if strings.Contains(firstExpr, ".tmp") || strings.Contains(firstExpr, ".part") {
      sourceTemp = true
    }
    if !sourceTemp {
      return false
    }
    secondExpr := parts[1]
    secondVar := contractFirstVar(secondExpr)
    lowerSecond := strings.ToLower(secondExpr)
    if strings.Contains(lowerSecond, "cache") || strings.Contains(lowerSecond, "blob") || strings.Contains(lowerSecond, "digest") || strings.Contains(lowerSecond, "hash") {
      return true
    }
    if secondVar != "" {
      if contractVarIsCacheDerived(text, secondVar, make(map[string]bool)) {
        return true
      }
      for _, rhs := range contractAssignmentRHSList(text, secondVar) {
        lr := strings.ToLower(rhs)
        if strings.Contains(lr, "cache") || strings.Contains(lr, "blob") || strings.Contains(lr, "digest") || strings.Contains(lr, "hash") {
          return true
        }
      }
    }
    if strings.Contains(lowerSlice, "cache") || strings.Contains(lowerSlice, "blob") {
      return true
    }
    return false
  }
  if strings.Contains(firstExpr, ".tmp") || strings.Contains(firstExpr, ".part") {
    return true
  }
  lowerFirst := strings.ToLower(firstExpr)
  if strings.Contains(lowerFirst, "cache") || strings.Contains(lowerFirst, "blob") {
    return true
  }
  if firstVar != "" {
    if contractVarIsTempDerived(text, firstVar, make(map[string]bool)) {
      return true
    }
    if contractVarIsWxCreated(text, firstVar) {
      return true
    }
    if contractVarIsCacheDerived(text, firstVar, make(map[string]bool)) {
      return true
    }
    return false
  }
  for _, ident := range contractIdentList(firstExpr) {
    if contractVarIsTempDerived(text, ident, make(map[string]bool)) {
      return true
    }
    if contractVarIsWxCreated(text, ident) {
      return true
    }
    if contractVarIsCacheDerived(text, ident, make(map[string]bool)) {
      return true
    }
  }
  return false
}
