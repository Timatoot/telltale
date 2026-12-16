package typescript

import sitter "github.com/tree-sitter/go-tree-sitter"

func (f *sourceFile) ftToolObjectFields(n *sitter.Node) (fields, bool) {
 if n == nil {
  return fields{}, false
 }
 resolved := f.constantValue(n)
 if resolved == nil {
  return fields{}, false
 }
 resolved = unwrapExpr(resolved)
 if kind(resolved) != "object" {
  return fields{}, false
 }
 if f.mutated[resolved.Id()] {
  return fields{}, false
 }
 obj := f.object(resolved)
 if len(obj.values) == 0 {
  return obj, false
 }
 return obj, true
}

func ftSchemaField(obj fields) string {
 if obj.values["inputSchema"] != nil {
  return "inputSchema"
 }
 if obj.values["schema"] != nil {
  return "schema"
 }
 if obj.values["parameters"] != nil {
  return "parameters"
 }
 return "inputSchema"
}

func (f *sourceFile) ftExistingToolNames() map[string]bool {
 m := make(map[string]bool, len(f.result.Tools))
 for _, t := range f.result.Tools {
  if t.Name != "" {
   m[t.Name] = true
  }
 }
 return m
}

func (f *sourceFile) ftHasPendingLoopAt(line int) bool {
 for _, pl := range f.pendingLoops {
  if pl.site.Path == f.path && pl.site.StartLine == line {
   return true
  }
 }
 return false
}

func (f *sourceFile) ftRegisterToolCall(reg registration) {
 call := reg.call
 argsNode := call.ChildByFieldName("arguments")
 var args []*sitter.Node
 for a := range children(argsNode) {
  args = append(args, a)
 }
 if len(args) > 0 {
  if obj, ok := f.ftToolObjectFields(args[0]); ok {
   if nameNode, has := obj.values["name"]; has && nameNode != nil {
    if name := f.constString(nameNode); name != nil {
     t := f.newToolExpr(call, nameNode, name)
     f.readConfig(&t, obj, ftSchemaField(obj), false)
     hb := reg.handler
     if hb.handler == nil && hb.ref.file == "" {
      if len(args) >= 2 {
       hb = f.value(args[1], nil)
      } else if exec := obj.values["execute"]; exec != nil {
       hb = f.value(exec, nil)
      } else if exec := obj.values["handler"]; exec != nil {
       hb = f.value(exec, nil)
      }
     }
     if hb.handler != nil || hb.ref.file != "" {
      f.targets[len(f.result.Tools)] = f.handlerReference(hb)
     }
     f.result.Tools = append(f.result.Tools, t)
     return
    }
   }
  }
 }
 f.register(call, reg.method, reg.handler)
}

func (f *sourceFile) ftRegisterAddTool(reg registration) {
 call := reg.call
 argsNode := call.ChildByFieldName("arguments")
 var args []*sitter.Node
 for a := range children(argsNode) {
  args = append(args, a)
 }
 if len(args) >= 2 {
  if name := f.constString(args[0]); name != nil {
   t := f.newToolExpr(call, args[0], name)
   cfg := f.object(f.constantValue(args[1]))
   f.readConfig(&t, cfg, ftSchemaField(cfg), false)
   hb := reg.handler
   if hb.handler == nil && hb.ref.file == "" {
    hb = f.value(args[len(args)-1], nil)
   }
   if hb.handler != nil || hb.ref.file != "" {
    f.targets[len(f.result.Tools)] = f.handlerReference(hb)
   }
   f.result.Tools = append(f.result.Tools, t)
   return
  }
 }
 if len(args) == 0 {
  t := f.newToolExpr(call, nil, nil)
  f.result.Tools = append(f.result.Tools, t)
  return
 }
 obj := f.object(f.constantValue(args[0]))
 nameNode := obj.values["name"]
 t := f.newToolExpr(call, nameNode, f.constString(nameNode))
 f.readConfig(&t, obj, ftSchemaField(obj), false)
 f.targets[len(f.result.Tools)] = f.handlerReference(reg.handler)
 f.result.Tools = append(f.result.Tools, t)
}

func (f *sourceFile) ftCollectLocalFunctions(root *sitter.Node) map[string]*sitter.Node {
 m := make(map[string]*sitter.Node)
 var visit func(n *sitter.Node, depth int)
 visit = func(n *sitter.Node, depth int) {
  if n == nil || depth > maxDepth {
   return
  }
  switch kind(n) {
  case "function_declaration":
   if nameNode := n.ChildByFieldName("name"); nameNode != nil {
    name := f.text(nameNode)
    if name != "" {
     if _, exists := m[name]; !exists {
      m[name] = n
     }
    }
   }
  case "variable_declarator":
   if nameNode := n.ChildByFieldName("name"); kind(nameNode) == "identifier" {
    if v := unwrapExpr(n.ChildByFieldName("value")); isFunction(v) {
     name := f.text(nameNode)
     if _, exists := m[name]; !exists {
      m[name] = v
     }
    }
   }
  }
  for c := range children(n) {
   visit(c, depth+1)
  }
 }
 visit(root, 0)
 return m
}

func (f *sourceFile) ftFindReturnObject(fn *sitter.Node) *sitter.Node {
 if fn == nil {
  return nil
 }
 body := fn.ChildByFieldName("body")
 if body == nil {
  return nil
 }
 if kind(body) != "statement_block" {
  b := unwrapExpr(body)
  if kind(b) == "object" {
   return b
  }
  return nil
 }
 var result *sitter.Node
 var visit func(n *sitter.Node, depth int)
 visit = func(n *sitter.Node, depth int) {
  if n == nil || depth > maxDepth || result != nil {
   return
  }
  if isFunction(n) && n.Id() != fn.Id() {
   return
  }
  if kind(n) == "return_statement" {
   v := unwrapExpr(first(n))
   if kind(v) == "object" {
    result = v
   }
   return
  }
  for c := range children(n) {
   visit(c, depth+1)
  }
 }
 visit(body, 0)
 return result
}

func (f *sourceFile) ftSubtreeHasRegistrationCall(n *sitter.Node) bool {
 found := false
 var visit func(x *sitter.Node, depth int)
 visit = func(x *sitter.Node, depth int) {
  if x == nil || depth > maxDepth || found {
   return
  }
  if kind(x) == "call_expression" {
   fn := unwrapExpr(x.ChildByFieldName("function"))
   if kind(fn) == "member_expression" {
    prop := f.text(fn.ChildByFieldName("property"))
    if prop == "registerTool" || prop == "tool" || prop == "addTool" {
     found = true
     return
    }
   }
  }
  for c := range children(x) {
   visit(c, depth+1)
  }
 }
 visit(n, 0)
 return found
}

func (f *sourceFile) ftResolveStaticArray(n *sitter.Node) ([]*sitter.Node, bool) {
 if n == nil {
  return nil, false
 }
 u := unwrapExpr(n)
 var arr *sitter.Node
 switch kind(u) {
 case "array":
  arr = u
 case "identifier":
  resolved := f.constantValue(u)
  if resolved == nil {
   return nil, false
  }
  resolved = unwrapExpr(resolved)
  if kind(resolved) != "array" {
   return nil, false
  }
  arr = resolved
 default:
  return nil, false
 }
 if f.mutated[arr.Id()] {
  return nil, false
 }
 var elems []*sitter.Node
 for c := range children(arr) {
  if kind(c) == "spread_element" {
   return nil, false
  }
  elems = append(elems, c)
 }
 return elems, true
}

func (f *sourceFile) ftLoopVarName(left *sitter.Node) string {
 if left == nil {
  return ""
 }
 u := unwrapExpr(left)
 if kind(u) == "identifier" {
  return f.text(u)
 }
 result := ""
 var visit func(n *sitter.Node, depth int)
 visit = func(n *sitter.Node, depth int) {
  if n == nil || depth > maxDepth || result != "" {
   return
  }
  if kind(n) == "variable_declarator" {
   nameNode := n.ChildByFieldName("name")
   if kind(nameNode) == "identifier" {
    result = f.text(nameNode)
   } else {
    result = "__destructure__"
   }
   return
  }
  for c := range children(n) {
   visit(c, depth+1)
  }
 }
 visit(left, 0)
 if result == "__destructure__" {
  return ""
 }
 return result
}

func (f *sourceFile) ftCollectCalls(body *sitter.Node) []*sitter.Node {
 var out []*sitter.Node
 var visit func(n *sitter.Node, depth int)
 visit = func(n *sitter.Node, depth int) {
  if n == nil || depth > maxDepth {
   return
  }
  if isFunction(n) {
   return
  }
  if kind(n) == "call_expression" {
   out = append(out, n)
  }
  for c := range children(n) {
   visit(c, depth+1)
  }
 }
 visit(body, 0)
 return out
}

func (f *sourceFile) ftRegistrationForCall(call *sitter.Node) *registration {
 for i := range f.registrations {
  if f.registrations[i].call != nil && f.registrations[i].call.Id() == call.Id() {
   return &f.registrations[i]
  }
 }
 return nil
}

func (f *sourceFile) ftIsLoopVarField(n *sitter.Node, loopVar string) bool {
 if n == nil {
  return false
 }
 u := unwrapExpr(n)
 if kind(u) != "member_expression" {
  return false
 }
 obj := unwrapExpr(u.ChildByFieldName("object"))
 return kind(obj) == "identifier" && f.text(obj) == loopVar
}

func (f *sourceFile) ftAppendNamedTool(site *sitter.Node, nameNode *sitter.Node, name *string, obj fields, hasObj bool, descNode *sitter.Node, handlerNode *sitter.Node, existing map[string]bool) bool {
 if name == nil || *name == "" || existing[*name] {
  return false
 }
 t := f.newToolExpr(site, nameNode, name)
 if hasObj {
  f.readConfig(&t, obj, ftSchemaField(obj), false)
 } else if descNode != nil {
  t.DeclaredDescription, t.DescriptionResolved = f.description(&t, "description", descNode, false)
 }
 var hb binding
 if handlerNode != nil {
  hb = f.value(handlerNode, nil)
 }
 if hb.handler != nil || hb.ref.file != "" {
  f.targets[len(f.result.Tools)] = f.handlerReference(hb)
 }
 f.result.Tools = append(f.result.Tools, t)
 existing[*name] = true
 return true
}

func (f *sourceFile) ftTryToolElement(elem *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, allowUnnamed bool, processed map[uintptr]bool) {
 if elem == nil {
  return
 }
 u := unwrapExpr(elem)
 switch kind(u) {
 case "object":
  obj := f.object(u)
  nameNode := obj.values["name"]
  name := f.constString(nameNode)
  if name == nil {
   return
  }
  handlerNode := obj.values["execute"]
  if handlerNode == nil {
   handlerNode = obj.values["handler"]
  }
  f.ftAppendNamedTool(u, nameNode, name, obj, true, nil, handlerNode, existing)
 case "identifier":
  obj, ok := f.ftToolObjectFields(u)
  if !ok {
   return
  }
  nameNode := obj.values["name"]
  name := f.constString(nameNode)
  if name == nil {
   return
  }
  handlerNode := obj.values["execute"]
  if handlerNode == nil {
   handlerNode = obj.values["handler"]
  }
  f.ftAppendNamedTool(u, nameNode, name, obj, true, nil, handlerNode, existing)
 case "call_expression":
  callee := unwrapExpr(u.ChildByFieldName("function"))
  calleeName := ""
  var calleeID uintptr
  if kind(callee) == "identifier" {
   calleeName = f.text(callee)
   calleeID = callee.Id()
  } else if kind(callee) == "member_expression" {
   calleeName = f.text(callee.ChildByFieldName("property"))
   calleeID = callee.Id()
  } else {
   return
  }
  if fnNode, ok := localFns[calleeName]; ok {
   retObj := f.ftFindReturnObject(fnNode)
   if retObj == nil {
    return
   }
   obj := f.object(retObj)
   nameNode := obj.values["name"]
   name := f.constString(nameNode)
   if name == nil {
    return
   }
   handlerNode := obj.values["execute"]
   if handlerNode == nil {
    handlerNode = obj.values["handler"]
   }
   f.ftAppendNamedTool(u, nameNode, name, obj, true, nil, handlerNode, existing)
   return
  }
  if !allowUnnamed {
   return
  }
  isImported := false
  if ref, ok := f.importRefs[calleeID]; ok && ref.file != "" {
   isImported = true
  }
  if hr, ok := f.nodeHandlers[calleeID]; ok && hr.imported.file != "" {
   isImported = true
  }
  if !isImported {
   return
  }
  if processed[u.Id()] {
   return
  }
  processed[u.Id()] = true
  t := f.newToolExpr(u, nil, nil)
  f.result.Tools = append(f.result.Tools, t)
 }
}

func (f *sourceFile) ftTryDefineToolElement(elem *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool) {
 if elem == nil {
  return
 }
 u := unwrapExpr(elem)
 if kind(u) != "call_expression" {
  return
 }
 callee := unwrapExpr(u.ChildByFieldName("function"))
 if kind(callee) != "identifier" {
  return
 }
 fnNode, ok := localFns[f.text(callee)]
 if !ok {
  return
 }
 retObj := f.ftFindReturnObject(fnNode)
 if retObj == nil {
  return
 }
 if !f.ftSubtreeHasRegistrationCall(retObj) {
  return
 }
 hasRegister := false
 if f.object(retObj).values["register"] != nil {
  hasRegister = true
 }
 if !hasRegister {
  for c := range children(retObj) {
   if kind(c) == "method_definition" && f.text(c.ChildByFieldName("name")) == "register" {
    hasRegister = true
   }
  }
 }
 if !hasRegister {
  return
 }
 argsNode := u.ChildByFieldName("arguments")
 var args []*sitter.Node
 for a := range children(argsNode) {
  args = append(args, a)
 }
 if len(args) == 0 {
  return
 }
 nameNode := args[0]
 name := f.constString(nameNode)
 if name == nil {
  return
 }
 var descNode *sitter.Node
 if len(args) >= 2 {
  second := args[1]
  if f.constString(second) != nil {
   descNode = second
  } else if obj, ok := f.ftToolObjectFields(second); ok {
   descNode = obj.values["description"]
  }
 }
 var handlerNode *sitter.Node
 if len(args) >= 3 {
  handlerNode = args[2]
 }
 f.ftAppendNamedTool(u, nameNode, name, fields{}, false, descNode, handlerNode, existing)
}

func (f *sourceFile) ftProcessForLoop(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, processed map[uintptr]bool) {
 left := n.ChildByFieldName("left")
 right := n.ChildByFieldName("right")
 body := n.ChildByFieldName("body")
 if left == nil || right == nil || body == nil {
  return
 }
 loopVar := f.ftLoopVarName(left)
 if loopVar == "" {
  return
 }
 elems, ok := f.ftResolveStaticArray(right)
 if !ok || len(elems) == 0 || len(elems) > 8 {
  return
 }
 calls := f.ftCollectCalls(body)
 for _, call := range calls {
  if f.remaining < 0 {
   return
  }
  fnNode := unwrapExpr(call.ChildByFieldName("function"))
  if kind(fnNode) != "member_expression" {
   continue
  }
  prop := f.text(fnNode.ChildByFieldName("property"))
  objNode := unwrapExpr(fnNode.ChildByFieldName("object"))
  argsNode := call.ChildByFieldName("arguments")
  var args []*sitter.Node
  for a := range children(argsNode) {
   args = append(args, a)
  }
  switch {
  case prop == "register" && kind(objNode) == "identifier" && f.text(objNode) == loopVar:
   if len(args) < 1 {
    continue
   }
   for _, elem := range elems {
    f.ftTryDefineToolElement(elem, localFns, existing)
   }
  case prop == "addTool" && len(args) >= 1 && kind(unwrapExpr(args[0])) == "identifier" && f.text(unwrapExpr(args[0])) == loopVar:
   reg := f.ftRegistrationForCall(call)
   if reg == nil {
    continue
   }
   line := int(call.StartPosition().Row) + 1
   if f.ftHasPendingLoopAt(line) {
    continue
   }
   for _, elem := range elems {
    f.ftTryToolElement(elem, localFns, existing, true, processed)
   }
  case (prop == "registerTool" || prop == "tool") && len(args) >= 1 && f.ftIsLoopVarField(args[0], loopVar):
   reg := f.ftRegistrationForCall(call)
   if reg == nil {
    continue
   }
   line := int(call.StartPosition().Row) + 1
   if f.ftHasPendingLoopAt(line) {
    continue
   }
   for _, elem := range elems {
    f.ftTryToolElement(elem, localFns, existing, false, processed)
   }
  }
 }
}

func (f *sourceFile) ftScanLoops(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, processed map[uintptr]bool, depth int) {
 if n == nil || depth > maxDepth || f.remaining < 0 {
  return
 }
 if kind(n) == "for_in_statement" {
  f.ftProcessForLoop(n, localFns, existing, processed)
 }
 for c := range children(n) {
  f.ftScanLoops(c, localFns, existing, processed, depth+1)
 }
}

func (f *sourceFile) ftProcessRegistrarCall(call *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, processed map[uintptr]bool) {
 callee := unwrapExpr(call.ChildByFieldName("function"))
 if kind(callee) != "identifier" {
  return
 }
 fnNode, ok := localFns[f.text(callee)]
 if !ok || fnNode == nil {
  return
 }
 if !f.ftSubtreeHasRegistrationCall(fnNode) {
  return
 }
 for _, reg := range f.registrations {
  if reg.owner != nil && reg.owner.Id() == fnNode.Id() && reg.call != nil {
   line := int(reg.call.StartPosition().Row) + 1
   if f.ftHasPendingLoopAt(line) {
    return
   }
  }
 }
 argsNode := call.ChildByFieldName("arguments")
 var args []*sitter.Node
 for a := range children(argsNode) {
  args = append(args, a)
 }
 for _, arg := range args {
  obj, ok := f.ftToolObjectFields(arg)
  if !ok {
   continue
  }
  toolsNode := obj.values["tools"]
  if toolsNode == nil {
   continue
  }
  serverNode := obj.values["server"]
  if serverNode == nil {
   continue
  }
  resolved := f.constantValue(serverNode)
  if resolved == nil || kind(unwrapExpr(resolved)) != "new_expression" {
   continue
  }
  elems, ok := f.ftResolveStaticArray(toolsNode)
  if !ok || len(elems) == 0 || len(elems) > 8 {
   continue
  }
  for _, elem := range elems {
   f.ftTryToolElement(elem, localFns, existing, false, processed)
  }
  return
 }
}

func (f *sourceFile) ftScanCallSites(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, processed map[uintptr]bool, depth int) {
 if n == nil || depth > maxDepth || f.remaining < 0 {
  return
 }
 if kind(n) == "call_expression" {
  f.ftProcessRegistrarCall(n, localFns, existing, processed)
 }
 for c := range children(n) {
  f.ftScanCallSites(c, localFns, existing, processed, depth+1)
 }
}

func (f *sourceFile) ftMaterializeFactoryLoopTools() {
 if f.rootNode == nil || f.remaining < 0 {
  return
 }
 existing := f.ftExistingToolNames()
 localFns := f.ftCollectLocalFunctions(f.rootNode)
 processed := make(map[uintptr]bool)
 f.ftScanLoops(f.rootNode, localFns, existing, processed, 0)
 f.ftScanCallSites(f.rootNode, localFns, existing, processed, 0)
}
