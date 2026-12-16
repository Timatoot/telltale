package python

import (
  "slices"
  "strings"
  sitter "github.com/tree-sitter/go-tree-sitter"
)

func isKnownBareToolImport(q string) bool {
  if q == `` || q == serverInstance {
    return false
  }
  switch q {
  case `fastmcp.tools.tool`, `fastmcp.tool`, `dedalus_mcp.tool`, `zeromcp.tool`, `mcp.tool`:
    return true
  }
  if strings.HasPrefix(q, `fastmcp.`) && strings.HasSuffix(q, `.tool`) {
    return true
  }
  if strings.HasPrefix(q, `mcp.`) && strings.HasSuffix(q, `.tool`) {
    return true
  }
  if strings.HasPrefix(q, `dedalus_mcp.`) && strings.HasSuffix(q, `.tool`) {
    return true
  }
  if strings.HasPrefix(q, `zeromcp.`) && strings.HasSuffix(q, `.tool`) {
    return true
  }
  return false
}

func (f *sourceFile) isTrustedImportedServer(obj *sitter.Node, env *scope) bool {
  if obj == nil || env == nil || obj.Kind() != `identifier` {
    return false
  }
  name := f.text(obj)
  if name != `mcp` {
    return false
  }
  if f.sdkLine == 0 {
    return false
  }
  b := env.lookup(name)
  if b.qualified == `` || b.qualified == serverInstance {
    return false
  }
  if b.imported.file != `` {
    return false
  }
  return b.imported.name == `mcp` || strings.HasSuffix(b.qualified, `.mcp`)
}

func (f *sourceFile) receiverIsKnownServer(obj *sitter.Node, env *scope) bool {
  if obj == nil || env == nil {
    return false
  }
  sv := f.serverValue(obj, env)
  if sv.qualified == serverInstance || sv.low != nil {
    return true
  }
  if sv.origin.kind == originImport || sv.origin.kind == originConcrete {
    return true
  }
  if obj.Kind() == `identifier` {
    b := env.lookup(f.text(obj))
    if b.serverKind() != unknownServer || b.subclass != unknownServer {
      return true
    }
    if b.toolDecorator {
      return true
    }
  }
  return f.isTrustedImportedServer(obj, env)
}

func (f *sourceFile) isToolDecoratorExpr(n *sitter.Node, env *scope) bool {
  for n != nil && n.Kind() == `parenthesized_expression` {
    n = firstChild(n)
  }
  if n == nil || env == nil {
    return false
  }
  switch n.Kind() {
  case `attribute`:
    attr := f.text(n.ChildByFieldName(`attribute`))
    if attr != `tool` && attr != `mcp_tool` {
      return false
    }
    obj := n.ChildByFieldName(`object`)
    return obj != nil && f.receiverIsKnownServer(obj, env)
  case `identifier`:
    b := env.lookup(f.text(n))
    return b.toolDecorator || isKnownBareToolImport(b.qualified)
  case `call`:
    fn := n.ChildByFieldName(`function`)
    if fn == nil {
      return false
    }
    isCast := false
    if fn.Kind() == `identifier` && f.text(fn) == `cast` {
      b := env.lookup(f.text(fn))
      if b.fn == nil && (b.qualified == `` || b.qualified == `typing.cast`) {
        isCast = true
      }
    }
    if fn.Kind() == `attribute` && f.text(fn.ChildByFieldName(`attribute`)) == `cast` && env.resolve(f.text(fn)) == `typing.cast` {
      isCast = true
    }
    if !isCast {
      return false
    }
    args := n.ChildByFieldName(`arguments`)
    var pos []*sitter.Node
    for a := range children(args) {
      if a.Kind() != `keyword_argument` {
        pos = append(pos, a)
      }
    }
    if len(pos) >= 2 {
      return f.isToolDecoratorExpr(pos[1], env)
    }
    return false
  }
  return false
}

func (f *sourceFile) isServerToolWrapper(fnNode *sitter.Node, env *scope) bool {
  if fnNode == nil || env == nil {
    return false
  }
  found := false
  f.fallbackWalk(fnNode, func(n *sitter.Node) {
    if found || n.Kind() != `return_statement` {
      return
    }
    for c := range children(n) {
      for c != nil && c.Kind() == `parenthesized_expression` {
        c = firstChild(c)
      }
      if c == nil {
        continue
      }
      if c.Kind() == `call` {
        callee := c.ChildByFieldName(`function`)
        if callee != nil && callee.Kind() == `attribute` {
          attr := f.text(callee.ChildByFieldName(`attribute`))
          if attr == `tool` || attr == `mcp_tool` {
            obj := callee.ChildByFieldName(`object`)
            if obj != nil && f.receiverIsKnownServer(obj, env) {
              found = true
              return
            }
          }
        }
        if callee != nil && callee.Kind() == `identifier` && env.lookup(f.text(callee)).toolDecorator {
          found = true
          return
        }
      }
      if c.Kind() == `attribute` {
        attr := f.text(c.ChildByFieldName(`attribute`))
        if attr == `tool` || attr == `mcp_tool` {
          obj := c.ChildByFieldName(`object`)
          if obj != nil && f.receiverIsKnownServer(obj, env) {
            found = true
            return
          }
        }
      }
    }
  })
  return found
}

func (f *sourceFile) isCustomToolDecorator(fnNode *sitter.Node, site *sitter.Node) bool {
  if fnNode == nil || site == nil {
    return false
  }
  hasSetattr := false
  f.fallbackWalk(fnNode, func(n *sitter.Node) {
    if hasSetattr || n.Kind() != `call` {
      return
    }
    callee := n.ChildByFieldName(`function`)
    if callee != nil && callee.Kind() == `identifier` && f.text(callee) == `setattr` {
      hasSetattr = true
    }
  })
  if !hasSetattr {
    return false
  }
  root := fallbackRoot(site)
  if root == nil {
    return false
  }
  hasFactory := false
  f.fallbackWalk(root, func(n *sitter.Node) {
    if hasFactory || n.Kind() != `call` {
      return
    }
    fn := n.ChildByFieldName(`function`)
    if fn == nil || fn.Kind() != `call` {
      return
    }
    inner := fn.ChildByFieldName(`function`)
    if inner != nil && inner.Kind() == `attribute` && f.text(inner.ChildByFieldName(`attribute`)) == `tool` {
      hasFactory = true
    }
  })
  return hasFactory
}

func (f *sourceFile) isBareToolDecorator(name string, env *scope, site *sitter.Node) bool {
  if name == `` || env == nil {
    return false
  }
  b := env.lookup(name)
  if b.toolDecorator {
    return true
  }
  if isKnownBareToolImport(b.qualified) {
    return true
  }
  if b.fn != nil && b.fn.node != nil {
    if f.isServerToolWrapper(b.fn.node, env) {
      return true
    }
    if f.isCustomToolDecorator(b.fn.node, site) {
      return true
    }
  }
  return false
}

func (f *sourceFile) isWrapperReturnCall(call *sitter.Node) bool {
  if call == nil || call.Parent() == nil || call.Parent().Kind() != `return_statement` {
    return false
  }
  var fnNode *sitter.Node
  for p := call.Parent(); p != nil; p = p.Parent() {
    if p.Kind() == `function_definition` {
      fnNode = p
      break
    }
  }
  if fnNode == nil {
    return false
  }
  first := firstChild(call.ChildByFieldName(`arguments`))
  if first == nil || first.Kind() != `identifier` {
    return false
  }
  paramName := f.text(first)
  for param := range children(fnNode.ChildByFieldName(`parameters`)) {
    if ident := parameterName(param); ident != nil && f.text(ident) == paramName {
      return true
    }
  }
  return false
}

func (f *sourceFile) matchClassToolRegister(call *sitter.Node, env *scope, state walkState) bool {
  if call == nil || env == nil {
    return false
  }
  callee := call.ChildByFieldName(`function`)
  if callee == nil {
    return false
  }
  calleeName := ``
  if callee.Kind() == `identifier` {
    calleeName = f.text(callee)
    if !strings.Contains(calleeName, `add_tool`) {
      return false
    }
  } else if callee.Kind() == `attribute` {
    if f.text(callee.ChildByFieldName(`attribute`)) != `add_tool` {
      return false
    }
  } else {
    return false
  }
  args := call.ChildByFieldName(`arguments`)
  if args == nil {
    return false
  }
  loopVar := ``
  selfName := ``
  foundGetattr := false
  for a := range children(args) {
    if a.Kind() == `keyword_argument` || a.Kind() != `call` {
      continue
    }
    fn := a.ChildByFieldName(`function`)
    if fn == nil || fn.Kind() != `identifier` || f.text(fn) != `getattr` {
      continue
    }
    var pos []*sitter.Node
    for ga := range children(a.ChildByFieldName(`arguments`)) {
      if ga.Kind() != `keyword_argument` {
        pos = append(pos, ga)
      }
    }
    if len(pos) < 2 || pos[0].Kind() != `identifier` || pos[1].Kind() != `identifier` {
      continue
    }
    selfName = f.text(pos[0])
    loopVar = f.text(pos[1])
    foundGetattr = true
    break
  }
  if !foundGetattr {
    return false
  }
  var forNode *sitter.Node
  for p := call.Parent(); p != nil; p = p.Parent() {
    if p.Kind() != `for_statement` {
      continue
    }
    right := p.ChildByFieldName(`right`)
    if right == nil || right.Kind() != `call` {
      continue
    }
    fn := right.ChildByFieldName(`function`)
    if fn == nil || fn.Kind() != `identifier` || f.text(fn) != `dir` {
      continue
    }
    first := firstChild(right.ChildByFieldName(`arguments`))
    if first == nil || first.Kind() != `identifier` || f.text(first) != selfName {
      continue
    }
    left := p.ChildByFieldName(`left`)
    if left != nil && left.Kind() == `identifier` && f.text(left) == loopVar {
      forNode = p
      break
    }
  }
  if forNode == nil {
    return false
  }
  var classNode *sitter.Node
  for p := call.Parent(); p != nil; p = p.Parent() {
    if p.Kind() == `class_definition` {
      classNode = p
      break
    }
  }
  if classNode == nil {
    return false
  }
  if callee.Kind() == `identifier` {
    var fnNode *sitter.Node
    for p := call.Parent(); p != nil; p = p.Parent() {
      if p.Kind() == `function_definition` {
        fnNode = p
        break
      }
    }
    if fnNode == nil {
      return false
    }
    aliasOK := false
    f.fallbackWalk(fnNode, func(n *sitter.Node) {
      if aliasOK || n.Kind() != `assignment` {
        return
      }
      left := n.ChildByFieldName(`left`)
      right := n.ChildByFieldName(`right`)
      if left != nil && right != nil && left.Kind() == `identifier` && f.text(left) == calleeName && right.Kind() == `attribute` && f.text(right.ChildByFieldName(`attribute`)) == `add_tool` {
        aliasOK = true
      }
    })
    if !aliasOK {
      return false
    }
  }
  if f.sdkLine == 0 {
    txt := f.text(classNode)
    if !strings.Contains(txt, `FastMCP`) && !strings.Contains(txt, `MCPServer`) && !strings.Contains(txt, `McpServer`) {
      return false
    }
  }
  prefix := `tool_`
  f.fallbackWalk(forNode, func(n *sitter.Node) {
    if n.Kind() != `call` {
      return
    }
    fn := n.ChildByFieldName(`function`)
    if fn != nil && fn.Kind() == `attribute` && f.text(fn.ChildByFieldName(`attribute`)) == `startswith` {
      a := firstChild(n.ChildByFieldName(`arguments`))
      if a != nil {
        if lit := f.literal(a); lit != nil && *lit != `` {
          prefix = *lit
        }
      }
    }
  })
  var methods []*sitter.Node
  for stmt := range children(classNode.ChildByFieldName(`body`)) {
    var fn *sitter.Node
    if stmt.Kind() == `function_definition` {
      fn = stmt
    } else if stmt.Kind() == `decorated_definition` {
      fn = stmt.ChildByFieldName(`definition`)
    }
    if fn == nil || fn.Kind() != `function_definition` {
      continue
    }
    if strings.HasPrefix(f.text(fn.ChildByFieldName(`name`)), prefix) {
      methods = append(methods, fn)
    }
  }
  if len(methods) == 0 {
    return false
  }
  for _, mNode := range methods {
    if !f.allowRegistration() {
      return false
    }
    mName := f.text(mNode.ChildByFieldName(`name`))
    toolName := strings.TrimPrefix(mName, prefix)
    if toolName == `` {
      toolName = mName
    }
    loc := f.location(mNode)
    if loc == nil {
      continue
    }
    siteCopy := *loc
    reg := registration{}
    reg.DeclarationLocation = &siteCopy
    reg.SourceLocation = &siteCopy
    reg.DescriptionResolved = true
    if fnDef := f.function(mNode, env); fnDef != nil {
      params := fnDef.params
      if len(params) > 0 && params[0].Name == selfName {
        params = params[1:]
      }
      reg.Parameters = slices.Clone(params)
      reg.parameterGaps()
    }
    reg.Name = toolName
    n := toolName
    reg.name = &n
    idx := len(f.tools)
    f.tools = append(f.tools, reg)
    f.materializedTools = true
    if bodyNode := mNode.ChildByFieldName(`body`); bodyNode != nil {
      f.handlers = append(f.handlers, handlerUse{idx, bodyNode.Id()})
    }
  }
  return true
}
