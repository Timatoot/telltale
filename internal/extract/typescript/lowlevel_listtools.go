package typescript

import (
 "bytes"
 "path"
 "strings"
 "unicode/utf8"
 sitter "github.com/tree-sitter/go-tree-sitter"
 js "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
 ts "github.com/tree-sitter/tree-sitter-typescript/bindings/go"
 "github.com/Timatoot/telltale/internal/extract/facts"
 "github.com/Timatoot/telltale/internal/ingest"
 "github.com/Timatoot/telltale/internal/model"
)

type lowLevelCollector struct {
 data []byte
 vars map[string]*sitter.Node
 funcs map[string]*sitter.Node
 methods map[string]*sitter.Node
 pushes map[string][]*sitter.Node
 handlers []*sitter.Node
}
type lowLevelCandidate struct {
 fields map[string]*sitter.Node
 nameNode *sitter.Node
 descNode *sitter.Node
 schemaNode *sitter.Node
 elemNode *sitter.Node
}
func unwrapLow(n *sitter.Node) *sitter.Node {
 for n != nil {
  switch kind(n) {
  case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
   if e := n.ChildByFieldName("expression"); e != nil { n = e; continue }
   if c := first(n); c != nil { n = c; continue }
   return n
  }
  return n
 }
 return nil
}
func isFunctionKind(k string) bool { return k == "arrow_function" || k == "function_expression" || k == "function_declaration" || k == "method_definition" }
func walkLow(n *sitter.Node, fn func(*sitter.Node)) {
 if n == nil { return }
 fn(n)
 for ch := range children(n) { walkLow(ch, fn) }
}
func (c *lowLevelCollector) text(n *sitter.Node) string {
 if n == nil { return "" }
 s := int(n.StartByte()); e := int(n.EndByte())
 if s < 0 || e > len(c.data) || s > e { return "" }
 return string(c.data[s:e])
}
func (c *lowLevelCollector) keyText(n *sitter.Node) string {
 if n == nil { return "" }
 if kind(n) == "string" { if s := c.stringValue(n, make(map[string]bool)); s != nil { return *s } }
 return c.text(n)
}
func (c *lowLevelCollector) stringValue(n *sitter.Node, visited map[string]bool) *string {
 if n == nil { return nil }
 n = unwrapLow(n); if n == nil { return nil }
 switch kind(n) {
 case "string", "template_string":
  txt := c.text(n)
  if strings.Contains(txt, "${") { return nil }
  if len(txt) >= 2 && (txt[0] == 34 || txt[0] == 39 || txt[0] == 96) && txt[len(txt)-1] == txt[0] { inner := txt[1 : len(txt)-1]; return &inner }
  return &txt
 case "identifier", "shorthand_property_identifier":
  name := c.text(n)
  if visited[name] { return nil }
  visited[name] = true; defer delete(visited, name)
  if v, ok := c.vars[name]; ok { return c.stringValue(v, visited) }
  return nil
 }
 return nil
}
func (c *lowLevelCollector) objectFields(obj *sitter.Node) map[string]*sitter.Node {
 obj = unwrapLow(obj); if obj == nil || kind(obj) != "object" { return nil }
 fields := make(map[string]*sitter.Node)
 for ch := range children(obj) {
  switch kind(ch) {
  case "pair":
   k := ch.ChildByFieldName("key"); v := ch.ChildByFieldName("value"); if k == nil || v == nil { continue }; fields[c.keyText(k)] = v
  case "shorthand_property_identifier":
   fields[c.text(ch)] = ch
  }
 }
 return fields
}
func (c *lowLevelCollector) returnExprs(fn *sitter.Node) []*sitter.Node {
 fn = unwrapLow(fn); if fn == nil { return nil }
 body := fn.ChildByFieldName("body"); if body == nil { return nil }
 if kind(body) != "statement_block" { return []*sitter.Node{body} }
 var out []*sitter.Node
 var rec func(n *sitter.Node)
 rec = func(n *sitter.Node) {
  if n == nil { return }
  k := kind(n)
  if isFunctionKind(k) { return }
  if k == "return_statement" { if ch := first(n); ch != nil { out = append(out, ch) }; return }
  for ch := range children(n) { rec(ch) }
 }
 rec(body); return out
}
func (c *lowLevelCollector) candidateFromObject(obj *sitter.Node) *lowLevelCandidate {
 fields := c.objectFields(obj); if fields == nil { return nil }
 cand := &lowLevelCandidate{fields: fields, elemNode: obj}
 cand.nameNode = fields["name"]; if cand.nameNode == nil { cand.nameNode = fields["ad"] }
 cand.descNode = fields["description"]; if cand.descNode == nil { cand.descNode = fields["aciklama"] }
 cand.schemaNode = fields["inputSchema"]; if cand.schemaNode == nil { cand.schemaNode = fields["girdiSemasi"] }; if cand.schemaNode == nil { cand.schemaNode = fields["schema"] }
 return cand
}
func (c *lowLevelCollector) candidateFromElement(elem *sitter.Node) *lowLevelCandidate {
 elem = unwrapLow(elem); if elem == nil { return nil }
 if kind(elem) == "identifier" {
  if v, ok := c.vars[c.text(elem)]; ok { v = unwrapLow(v); if kind(v) == "object" { return c.candidateFromObject(v) } }
  return nil
 }
 if kind(elem) == "object" { return c.candidateFromObject(elem) }
 return nil
}
func (c *lowLevelCollector) resolveFunctionNode(n *sitter.Node) *sitter.Node {
 n = unwrapLow(n); if n == nil { return nil }
 if kind(n) == "identifier" {
  name := c.text(n)
  if v, ok := c.vars[name]; ok { v = unwrapLow(v); if isFunctionKind(kind(v)) { return v } }
  if fn, ok := c.funcs[name]; ok { return fn }
  return nil
 }
 if isFunctionKind(kind(n)) { return n }
 return nil
}
func (c *lowLevelCollector) translateMapValue(val *sitter.Node, param string, destructured []string, rc lowLevelCandidate) *sitter.Node {
 if val == nil { return nil }
 v := unwrapLow(val); if v == nil { return nil }
 if kind(v) == "shorthand_property_identifier" { fname := c.text(v); if fv, ok := rc.fields[fname]; ok { return fv }; return v }
 if kind(v) == "identifier" {
  iname := c.text(v)
  for _, d := range destructured { if d == iname { if fv, ok := rc.fields[iname]; ok { return fv }; break } }
  return v
 }
 if kind(v) == "member_expression" {
  recv := unwrapLow(v.ChildByFieldName("object")); prop := c.text(v.ChildByFieldName("property"))
  if recv != nil && kind(recv) == "identifier" && param != "" && c.text(recv) == param { if fv, ok := rc.fields[prop]; ok { return fv } }
  return v
 }
 if kind(v) == "call_expression" {
  args := v.ChildByFieldName("arguments")
  for a := range children(args) {
   av := unwrapLow(a); if av == nil || kind(av) != "member_expression" { continue }
   recv := unwrapLow(av.ChildByFieldName("object")); prop := c.text(av.ChildByFieldName("property"))
   if recv != nil && kind(recv) == "identifier" && c.text(recv) == param { if fv, ok := rc.fields[prop]; ok { return fv } }
  }
  return v
 }
 return v
}
func (c *lowLevelCollector) applyMap(recv []lowLevelCandidate, cbNode *sitter.Node) []lowLevelCandidate {
 cb := unwrapLow(cbNode); if cb == nil || !isFunctionKind(kind(cb)) { return recv }
 param := ""; var destructured []string
 params := cb.ChildByFieldName("parameters")
 if params != nil {
  fp := unwrapLow(first(params))
  if fp != nil && kind(fp) != "identifier" && kind(fp) != "object_pattern" { if inner := first(fp); inner != nil { fp = unwrapLow(inner) } }
  if fp != nil && kind(fp) == "identifier" { param = c.text(fp) }
  if fp != nil && kind(fp) == "object_pattern" {
   for ch := range children(fp) {
    if kind(ch) == "shorthand_property_identifier" { destructured = append(destructured, c.text(ch)) } else if kind(ch) == "pair" { k := ch.ChildByFieldName("key"); if k != nil { destructured = append(destructured, c.keyText(k)) } } else { destructured = append(destructured, c.text(ch)) }
   }
  }
 }
 rets := c.returnExprs(cb); if len(rets) == 0 { return recv }
 ret := unwrapLow(rets[0]); if ret == nil || kind(ret) != "object" { return recv }
 retFields := c.objectFields(ret); if retFields == nil { return recv }
 var out []lowLevelCandidate
 for _, rc := range recv {
  nc := lowLevelCandidate{fields: rc.fields, elemNode: rc.elemNode}
  nc.nameNode = c.translateMapValue(retFields["name"], param, destructured, rc)
  nc.descNode = c.translateMapValue(retFields["description"], param, destructured, rc)
  nc.schemaNode = c.translateMapValue(retFields["inputSchema"], param, destructured, rc)
  if nc.nameNode == nil { nc.nameNode = rc.nameNode }
  if nc.descNode == nil { nc.descNode = rc.descNode }
  if nc.schemaNode == nil { nc.schemaNode = rc.schemaNode }
  out = append(out, nc)
 }
 return out
}
func (c *lowLevelCollector) resolveCandidates(expr *sitter.Node, visited map[string]bool) []lowLevelCandidate {
 if expr == nil { return nil }
 expr = unwrapLow(expr); if expr == nil { return nil }
 switch kind(expr) {
 case "array":
  var out []lowLevelCandidate
  for elem := range children(expr) {
   e := unwrapLow(elem)
   if e != nil && kind(e) == "spread_element" { out = append(out, c.resolveCandidates(first(e), visited)...); continue }
   if cand := c.candidateFromElement(e); cand != nil { out = append(out, *cand); continue }
   out = append(out, c.resolveCandidates(e, visited)...)
  }
  return out
 case "identifier":
  name := c.text(expr); if visited[name] { return nil }
  visited[name] = true; defer delete(visited, name)
  var out []lowLevelCandidate
  if v, ok := c.vars[name]; ok { out = append(out, c.resolveCandidates(v, visited)...) }
  for _, p := range c.pushes[name] { if cand := c.candidateFromElement(p); cand != nil { out = append(out, *cand) } else { out = append(out, c.resolveCandidates(p, visited)...) } }
  return out
 case "object":
  if cand := c.candidateFromObject(expr); cand != nil { return []lowLevelCandidate{*cand} }
  return nil
 case "spread_element":
  return c.resolveCandidates(first(expr), visited)
 case "member_expression":
  prop := c.text(expr.ChildByFieldName("property")); recv := unwrapLow(expr.ChildByFieldName("object"))
  if recv != nil && kind(recv) == "identifier" {
   if v, ok := c.vars[c.text(recv)]; ok { if fields := c.objectFields(v); fields != nil { if fv, ok := fields[prop]; ok { return c.resolveCandidates(fv, visited) } } }
  }
  return nil
 case "call_expression":
  fn := unwrapLow(expr.ChildByFieldName("function")); argsNode := expr.ChildByFieldName("arguments")
  var argList []*sitter.Node; for a := range children(argsNode) { argList = append(argList, a) }
  if fn != nil && kind(fn) == "member_expression" {
   prop := c.text(fn.ChildByFieldName("property")); recv := unwrapLow(fn.ChildByFieldName("object"))
   if prop == "filter" { return c.resolveCandidates(recv, visited) }
   if prop == "map" && len(argList) >= 1 { return c.applyMap(c.resolveCandidates(recv, visited), argList[0]) }
   if prop == "push" { return nil }
   if m, ok := c.methods[prop]; ok {
    key := "method:" + prop; if visited[key] { return nil }; visited[key] = true; defer delete(visited, key)
    var out []lowLevelCandidate; for _, ret := range c.returnExprs(m) { out = append(out, c.resolveCandidates(ret, visited)...) }; return out
   }
   if fnode, ok := c.funcs[prop]; ok {
    key := "func:" + prop; if visited[key] { return nil }; visited[key] = true; defer delete(visited, key)
    var out []lowLevelCandidate; for _, ret := range c.returnExprs(fnode) { out = append(out, c.resolveCandidates(ret, visited)...) }; return out
   }
   return nil
  }
  if fn != nil && kind(fn) == "identifier" {
   fname := c.text(fn); key := "func:" + fname; if visited[key] { return nil }; visited[key] = true; defer delete(visited, key)
   if fnode, ok := c.funcs[fname]; ok {
    var out []lowLevelCandidate; for _, ret := range c.returnExprs(fnode) { out = append(out, c.resolveCandidates(ret, visited)...) }; return out
   }
   return nil
  }
  return nil
 }
 return nil
}
func applyLowLevelListTools(snap *ingest.Snapshot, files []string, result *facts.Result) {
 if snap == nil || result == nil { return }
 existing := make([]model.ToolFact, len(result.Tools)); copy(existing, result.Tools)
 added := make(map[string]bool)
 p := sitter.NewParser(); defer p.Close()
 for _, filename := range files {
  lang, _ := ingest.LanguageForPath(filename)
  var grammar *sitter.Language
  switch lang {
  case model.LangJavaScript:
   grammar = sitter.NewLanguage(js.Language())
  case model.LangTypeScript:
   if path.Ext(filename) == ".tsx" { grammar = sitter.NewLanguage(ts.LanguageTSX()) } else { grammar = sitter.NewLanguage(ts.LanguageTypescript()) }
  default:
   continue
  }
  if err := p.SetLanguage(grammar); err != nil { continue }
  data, err := readSource(snap.Root(), filename); if err != nil { continue }
  if len(data) > readLimit || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 { continue }
  tree := p.Parse(data, nil); if tree == nil { continue }
  root := tree.RootNode(); if root == nil { continue }
  coll := &lowLevelCollector{data: data, vars: make(map[string]*sitter.Node), funcs: make(map[string]*sitter.Node), methods: make(map[string]*sitter.Node), pushes: make(map[string][]*sitter.Node)}
  walkLow(root, func(n *sitter.Node) {
   switch kind(n) {
   case "variable_declarator":
    nameNode := n.ChildByFieldName("name"); valNode := n.ChildByFieldName("value")
    if nameNode != nil && valNode != nil && kind(unwrapLow(nameNode)) == "identifier" {
     name := coll.text(nameNode); if _, ok := coll.vars[name]; !ok { coll.vars[name] = valNode }
     if isFunctionKind(kind(unwrapLow(valNode))) { coll.funcs[name] = valNode }
    }
   case "function_declaration":
    if nameNode := n.ChildByFieldName("name"); nameNode != nil { coll.funcs[coll.text(nameNode)] = n }
   case "method_definition":
    if nameNode := n.ChildByFieldName("name"); nameNode != nil { mname := coll.text(nameNode); if _, ok := coll.methods[mname]; !ok { coll.methods[mname] = n } }
   case "call_expression":
    fn := unwrapLow(n.ChildByFieldName("function"))
    if fn != nil && kind(fn) == "member_expression" {
     prop := coll.text(fn.ChildByFieldName("property"))
     if prop == "setRequestHandler" { coll.handlers = append(coll.handlers, n) }
     if prop == "push" {
      recv := unwrapLow(fn.ChildByFieldName("object"))
      if recv != nil && kind(recv) == "identifier" {
       rname := coll.text(recv); argsNode := n.ChildByFieldName("arguments")
       for a := range children(argsNode) {
        av := unwrapLow(a)
        if av != nil && kind(av) == "spread_element" { if inner := first(av); inner != nil { coll.pushes[rname] = append(coll.pushes[rname], inner) } } else if av != nil { coll.pushes[rname] = append(coll.pushes[rname], av) }
       }
      }
     }
    }
   }
  })
  f := &sourceFile{path: filename, lang: lang, data: data}
  for _, handlerCall := range coll.handlers {
   argsNode := handlerCall.ChildByFieldName("arguments"); var args []*sitter.Node; for a := range children(argsNode) { args = append(args, a) }
   if len(args) < 2 { continue }
   firstArg := unwrapLow(args[0]); isList := false
   if firstArg != nil && kind(firstArg) == "identifier" && coll.text(firstArg) == "ListToolsRequestSchema" { isList = true }
   if firstArg != nil && kind(firstArg) == "string" { if s := coll.stringValue(firstArg, make(map[string]bool)); s != nil && *s == "tools/list" { isList = true } }
   if !isList { continue }
   handlerFn := coll.resolveFunctionNode(args[1]); if handlerFn == nil { continue }
   for _, ret := range coll.returnExprs(handlerFn) {
    retU := unwrapLow(ret); var toolsExpr *sitter.Node
    if retU != nil && kind(retU) == "object" { fields := coll.objectFields(retU); fv, ok := fields["tools"]; if !ok { continue }; toolsExpr = fv } else { toolsExpr = retU }
    cands := coll.resolveCandidates(toolsExpr, make(map[string]bool))
    for _, cand := range cands {
     namePtr := coll.stringValue(cand.nameNode, make(map[string]bool)); if namePtr == nil || *namePtr == "" { continue }
     locNode := cand.elemNode; if locNode == nil { locNode = handlerCall }
     loc := f.location(locNode)
     duplicate := false
     for _, et := range existing {
      if et.DeclarationLocation != nil && et.DeclarationLocation.Path == filename && loc != nil && et.DeclarationLocation.StartLine == loc.StartLine { duplicate = true; break }
      if et.SourceLocation != nil && et.SourceLocation.Path == filename && loc != nil && et.SourceLocation.StartLine == loc.StartLine { duplicate = true; break }
      if et.Name == *namePtr {
       if et.DeclarationLocation != nil && et.DeclarationLocation.Path == filename { duplicate = true; break }
       if et.SourceLocation != nil && et.SourceLocation.Path == filename { duplicate = true; break }
      }
     }
     if duplicate { continue }
     key := filename + "|" + *namePtr; if added[key] { continue }; added[key] = true
     tool := model.ToolFact{DeclarationLocation: loc, SourceLocation: loc, DescriptionResolved: true, Name: *namePtr, ToolID: model.ToolIDForLanguage(lang, filename, namePtr, 1)}
     if cand.descNode != nil { if desc := coll.stringValue(cand.descNode, make(map[string]bool)); desc != nil { tool.DeclaredDescription = desc } }
     result.Tools = append(result.Tools, tool); existing = append(existing, tool)
    }
   }
  }
 }
}
