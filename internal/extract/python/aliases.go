package python

import (
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) fallbackWalk(root *sitter.Node, visit func(*sitter.Node)) {
	if root == nil {
		return
	}
	stack := []*sitter.Node{root}
	steps := 0
	for len(stack) > 0 {
		if steps >= 20000 {
			return
		}
		steps++
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		visit(n)
		var childNodes []*sitter.Node
		for child := range children(n) {
			childNodes = append(childNodes, child)
		}
		for i := len(childNodes) - 1; i >= 0; i-- {
			stack = append(stack, childNodes[i])
		}
	}
}

func fallbackRoot(n *sitter.Node) *sitter.Node {
	for n != nil && n.Parent() != nil {
		n = n.Parent()
	}
	return n
}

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
	if obj == nil || env == nil || obj.Kind() != `identifier` || f.sdkLine == 0 {
		return false
	}
	b := env.lookup(f.text(obj))
	if b.qualified == `` || b.qualified == serverInstance || b.imported.file != `` || b.imported.name == `` {
		return false
	}
	return trustedImportedMCPSymbol(b.imported.name, b.qualified)
}

func trustedImportedMCPSymbol(name, qualified string) bool {
	sym := strings.ToLower(name)
	switch sym {
	case "mcp", "mcp_server", "mcp_app", "server_mcp", "app_mcp":
		return true
	}
	module, ok := strings.CutSuffix(qualified, "."+name)
	if !ok {
		return false
	}
	for _, segment := range strings.FieldsFunc(strings.ToLower(module), func(r rune) bool { return r == '.' || r == '/' }) {
		switch segment {
		case "mcp", "fastmcp", "dedalus_mcp", "zeromcp":
			switch sym {
			case "server", "app", "instance":
				return true
			}
		}
	}
	return false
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

func (f *sourceFile) isCustomToolDecorator(fnNode *sitter.Node, site *sitter.Node, env *scope) bool {
	if fnNode == nil || site == nil || env == nil {
		return false
	}
	hasSetattr := false
	setattrKey := ""
	f.fallbackWalk(fnNode, func(n *sitter.Node) {
		if hasSetattr || n.Kind() != `call` {
			return
		}
		callee := n.ChildByFieldName(`function`)
		if callee == nil || callee.Kind() != `identifier` || f.text(callee) != `setattr` {
			return
		}
		args := n.ChildByFieldName(`arguments`)
		target := firstChild(args)
		if target == nil || target.Kind() != `identifier` || !f.identifierIsEnclosingParam(fnNode, n, f.text(target)) {
			return
		}
		hasSetattr = true
		if key := nthChild(args, 1); key != nil {
			if lit := f.metadataLiteral(key, env); lit != nil {
				setattrKey = *lit
			} else {
				setattrKey = f.text(key)
			}
		}
	})
	if !hasSetattr {
		return false
	}
	if f.fnContainsToolRegistration(fnNode, env) {
		return true
	}
	root := fallbackRoot(site)
	if root == nil {
		return false
	}
	targetName := f.decoratedFunctionName(site)
	linkedTarget := false
	hasRegistration := false
	keyLinked := false
	f.fallbackWalk(root, func(n *sitter.Node) {
		if n.Kind() != `call` {
			return
		}
		fn := n.ChildByFieldName(`function`)
		if fn == nil {
			return
		}
		if fn.Kind() == `call` {
			inner := fn.ChildByFieldName(`function`)
			if inner != nil && inner.Kind() == `attribute` {
				attr := f.text(inner.ChildByFieldName(`attribute`))
				if attr == `tool` || attr == `mcp_tool` {
					hasRegistration = true
					if targetName != "" && f.callHasIdentifierArg(n, targetName) {
						linkedTarget = true
					}
				}
			}
		}
		if fn.Kind() == `attribute` {
			attr := f.text(fn.ChildByFieldName(`attribute`))
			if attr == `tool` || attr == `mcp_tool` || attr == `add_tool` {
				hasRegistration = true
				if targetName != "" && f.callHasIdentifierArg(n, targetName) {
					linkedTarget = true
				}
			}
		}
		if setattrKey != "" && fn.Kind() == `identifier` && f.text(fn) == `getattr` {
			if key := nthChild(n.ChildByFieldName(`arguments`), 1); key != nil {
				value := f.text(key)
				if lit := f.metadataLiteral(key, env); lit != nil {
					value = *lit
				}
				if value == setattrKey {
					keyLinked = true
				}
			}
		}
	})
	return linkedTarget || (hasRegistration && keyLinked)
}

func (f *sourceFile) identifierIsEnclosingParam(stop, node *sitter.Node, name string) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == `function_definition` || p.Kind() == `lambda` {
			for param := range children(p.ChildByFieldName(`parameters`)) {
				if ident := parameterName(param); ident != nil && f.text(ident) == name {
					return true
				}
			}
		}
		if p.Id() == stop.Id() {
			break
		}
	}
	return false
}

func (f *sourceFile) decoratedFunctionName(site *sitter.Node) string {
	if site == nil || site.Parent() == nil || site.Parent().Kind() != `decorated_definition` {
		return ""
	}
	def := site.Parent().ChildByFieldName(`definition`)
	if def == nil || def.Kind() != `function_definition` {
		return ""
	}
	name := def.ChildByFieldName(`name`)
	if name == nil {
		return ""
	}
	return f.text(name)
}

func (f *sourceFile) callHasIdentifierArg(call *sitter.Node, name string) bool {
	for arg := range children(call.ChildByFieldName(`arguments`)) {
		if arg.Kind() == `identifier` && f.text(arg) == name {
			return true
		}
	}
	return false
}

func (f *sourceFile) fnContainsToolRegistration(fnNode *sitter.Node, env *scope) bool {
	found := false
	f.fallbackWalk(fnNode, func(n *sitter.Node) {
		if found || n.Kind() != `call` {
			return
		}
		fn := n.ChildByFieldName(`function`)
		if fn != nil && fn.Kind() == `call` {
			fn = fn.ChildByFieldName(`function`)
		}
		if fn == nil {
			return
		}
		switch fn.Kind() {
		case `attribute`:
			attr := f.text(fn.ChildByFieldName(`attribute`))
			if attr != `tool` && attr != `mcp_tool` && attr != `add_tool` {
				return
			}
			obj := fn.ChildByFieldName(`object`)
			if obj != nil && f.receiverIsKnownServer(obj, env) {
				found = true
			}
		case `identifier`:
			b := env.lookup(f.text(fn))
			if b.toolDecorator || isKnownBareToolImport(b.qualified) {
				found = true
			}
		}
	})
	return found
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
		if f.isCustomToolDecorator(b.fn.node, site, env) {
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
	if f.sdkLine == 0 && !f.classReferencesMCPServer(classNode, env) {
		return false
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
		if doc := docstring(mNode); doc != nil {
			reg.DeclaredDescription, reg.DescriptionResolved = f.toolDescription(&reg, doc, env)
		} else {
			reg.DescriptionResolved = false
		}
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

func (f *sourceFile) classReferencesMCPServer(classNode *sitter.Node, env *scope) bool {
	if classNode == nil {
		return false
	}
	if f.serverSubclass(classNode, env) != unknownServer {
		return true
	}
	found := false
	f.fallbackWalk(classNode, func(n *sitter.Node) {
		if found || n == nil {
			return
		}
		switch n.Kind() {
		case `identifier`, `attribute`:
			if f.serverType(n, env) != unknownServer {
				found = true
			}
		}
	})
	return found
}
