package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

type extFBIndex struct {
	consts  map[string]*sitter.Node
	funcs   map[string]*sitter.Node
	classes map[string]*sitter.Node
	src     string
}

func extFBWalk(n *sitter.Node, d int, v func(*sitter.Node)) {
	if n == nil || d > 512 {
		return
	}
	v(n)
	for c := range children(n) {
		extFBWalk(c, d+1, v)
	}
}

func extFBWalkNoNested(n *sitter.Node, d int, v func(*sitter.Node)) {
	if n == nil || d > 512 {
		return
	}
	v(n)
	for c := range children(n) {
		if isFunction(c) || kind(c) == `class` || kind(c) == `class_declaration` {
			continue
		}
		extFBWalkNoNested(c, d+1, v)
	}
}

func (f *sourceFile) extFBFallbackTools() {
	if len(f.result.Tools) > 0 || f.rootNode == nil || f.remaining < 0 {
		return
	}
	idx := f.extFBBuildIndex()
	if idx == nil {
		return
	}
	if f.extFBBoundTools(idx) > 0 {
		return
	}
	if f.extFBObjectTools(idx) > 0 {
		return
	}
	if f.extFBClassTools(idx) > 0 {
		return
	}
	f.extFBDynamicTools(idx)
}

func (f *sourceFile) extFBBuildIndex() *extFBIndex {
	idx := &extFBIndex{consts: make(map[string]*sitter.Node), funcs: make(map[string]*sitter.Node), classes: make(map[string]*sitter.Node), src: string(f.data)}
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		switch kind(n) {
		case `variable_declarator`:
			nameNode := n.ChildByFieldName(`name`)
			val := n.ChildByFieldName(`value`)
			if kind(nameNode) == `identifier` && val != nil {
				name := f.text(nameNode)
				if _, ok := idx.consts[name]; !ok {
					idx.consts[name] = val
				}
				if isFunction(unwrapExpr(val)) {
					if _, ok := idx.funcs[name]; !ok {
						idx.funcs[name] = unwrapExpr(val)
					}
				}
			}
		case `function_declaration`:
			if nn := n.ChildByFieldName(`name`); kind(nn) == `identifier` {
				name := f.text(nn)
				if _, ok := idx.funcs[name]; !ok {
					idx.funcs[name] = n
				}
			}
		case `class_declaration`, `class`:
			if nn := n.ChildByFieldName(`name`); kind(nn) == `identifier` || kind(nn) == `type_identifier` {
				name := f.text(nn)
				if _, ok := idx.classes[name]; !ok {
					idx.classes[name] = n
				}
			}
		}
	})
	return idx
}

func (f *sourceFile) extFBParamNames(fn *sitter.Node) []string {
	if fn == nil {
		return nil
	}
	if single := fn.ChildByFieldName(`parameter`); single != nil {
		if kind(single) == `identifier` {
			return []string{f.text(single)}
		}
		return []string{``}
	}
	params := fn.ChildByFieldName(`parameters`)
	if params == nil {
		return nil
	}
	var out []string
	for p := range children(params) {
		pat := p
		if kind(pat) == `required_parameter` || kind(pat) == `optional_parameter` {
			pat = pat.ChildByFieldName(`pattern`)
		}
		if kind(pat) == `identifier` {
			out = append(out, f.text(pat))
		} else {
			out = append(out, ``)
		}
	}
	return out
}

func (f *sourceFile) extFBClassFields(classNode *sitter.Node) (map[string]*sitter.Node, map[string]*sitter.Node) {
	fields := make(map[string]*sitter.Node)
	methods := make(map[string]*sitter.Node)
	body := classNode.ChildByFieldName(`body`)
	if body == nil {
		return fields, methods
	}
	for child := range children(body) {
		switch kind(child) {
		case `public_field_definition`, `field_definition`:
			nameNode := child.ChildByFieldName(`name`)
			if nameNode == nil {
				nameNode = child.ChildByFieldName(`property`)
			}
			if nameNode != nil {
				name := f.text(nameNode)
				if _, ok := fields[name]; !ok {
					fields[name] = child.ChildByFieldName(`value`)
				}
			}
		case `method_definition`:
			if nn := child.ChildByFieldName(`name`); nn != nil {
				methods[f.text(nn)] = child
			}
		}
	}
	return fields, methods
}

func (f *sourceFile) extFBCollectArgs(call *sitter.Node) []*sitter.Node {
	if call == nil {
		return nil
	}
	args := call.ChildByFieldName(`arguments`)
	if kind(args) != `arguments` {
		return nil
	}
	var out []*sitter.Node
	for a := range children(args) {
		out = append(out, a)
	}
	return out
}

func (f *sourceFile) extFBEnclosingFunction(node *sitter.Node) *sitter.Node {
	for p := node.Parent(); p != nil; p = p.Parent() {
		if isFunction(p) {
			return p
		}
		if kind(p) == `program` {
			break
		}
	}
	return nil
}

func (f *sourceFile) extFBFunctionName(fn *sitter.Node, idx *extFBIndex) string {
	if fn == nil {
		return ``
	}
	if nn := fn.ChildByFieldName(`name`); kind(nn) == `identifier` {
		return f.text(nn)
	}
	for name, node := range idx.funcs {
		if node.Id() == fn.Id() {
			return name
		}
	}
	if p := fn.Parent(); kind(p) == `variable_declarator` {
		if nn := p.ChildByFieldName(`name`); kind(nn) == `identifier` {
			return f.text(nn)
		}
	}
	return ``
}

func (f *sourceFile) extFBResolveToObject(node *sitter.Node, idx *extFBIndex, depth int) *sitter.Node {
	if node == nil || depth > 12 {
		return nil
	}
	n := unwrapExpr(node)
	switch kind(n) {
	case `object`:
		return n
	case `identifier`:
		if idx != nil {
			if v, ok := idx.consts[f.text(n)]; ok && v != nil {
				if kind(unwrapExpr(v)) == `identifier` && f.text(unwrapExpr(v)) == f.text(n) {
					return nil
				}
				return f.extFBResolveToObject(v, idx, depth+1)
			}
		}
		if cv := f.constantValue(n); cv != nil && cv.Id() != n.Id() {
			return f.extFBResolveToObject(cv, idx, depth+1)
		}
	case `member_expression`:
		objNode := f.extFBResolveToObject(n.ChildByFieldName(`object`), idx, depth+1)
		if objNode != nil {
			field := f.object(objNode).values[f.text(n.ChildByFieldName(`property`))]
			if field != nil {
				return f.extFBResolveToObject(field, idx, depth+1)
			}
		}
	}
	return nil
}

func (f *sourceFile) extFBObjectFields(node *sitter.Node, idx *extFBIndex) map[string]*sitter.Node {
	objNode := f.extFBResolveToObject(node, idx, 0)
	if objNode == nil {
		return nil
	}
	vals := f.object(objNode).values
	if len(vals) == 0 {
		return nil
	}
	return vals
}

func (f *sourceFile) extFBMemberField(node *sitter.Node, prop string, idx *extFBIndex) *sitter.Node {
	if node == nil || prop == `` {
		return nil
	}
	fields := f.extFBObjectFields(node, idx)
	if fields == nil {
		return nil
	}
	return fields[prop]
}

func (f *sourceFile) extFBStringVal(node *sitter.Node, idx *extFBIndex) *string {
	if node == nil {
		return nil
	}
	if s := f.constString(node); s != nil {
		return s
	}
	n := unwrapExpr(node)
	if kind(n) == `identifier` && idx != nil {
		if v, ok := idx.consts[f.text(n)]; ok && v != nil {
			if kind(unwrapExpr(v)) == `identifier` && f.text(unwrapExpr(v)) == f.text(n) {
				return nil
			}
			return f.extFBStringVal(v, idx)
		}
	}
	return nil
}

func (f *sourceFile) extFBFileHasToolContext(idx *extFBIndex) bool {
	return strings.Contains(idx.src, `McpServer`) || strings.Contains(idx.src, `registerTool`) || strings.Contains(idx.src, `ListToolsRequestSchema`) || strings.Contains(idx.src, `setRequestHandler`)
}

func (f *sourceFile) extFBEmit(site *sitter.Node, nameNode *sitter.Node, nameStr *string, descNode *sitter.Node, titleNode *sitter.Node, schemaNode *sitter.Node, annNode *sitter.Node, handlerNode *sitter.Node) {
	if site == nil {
		site = f.rootNode
	}
	tool := f.newToolExpr(site, nameNode, nameStr)
	if descNode != nil {
		tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, `description`, descNode, false)
	}
	if titleNode != nil {
		title, known := f.description(&tool, `title`, titleNode, false)
		tool.DeclaredTitle, tool.TitleOpaque = title, !known
	}
	if annNode != nil {
		f.annotations(&tool, annNode, false)
	}
	if schemaNode != nil {
		f.schema(&tool, schemaNode)
	}
	idx := len(f.result.Tools)
	if handlerNode != nil {
		if ref, ok := f.nodeHandlerRef(handlerNode); ok && (ref.body != nil || ref.imported.file != ``) {
			f.targets[idx] = ref
		} else if isFunction(unwrapExpr(handlerNode)) {
			f.targets[idx] = handlerRef{body: f.body(unwrapExpr(handlerNode))}
		}
	}
	f.result.Tools = append(f.result.Tools, tool)
}

func (f *sourceFile) extFBFindRegisterCalls(body *sitter.Node) []*sitter.Node {
	if body == nil {
		return nil
	}
	var out []*sitter.Node
	extFBWalkNoNested(body, 0, func(n *sitter.Node) {
		if kind(n) != `call_expression` {
			return
		}
		callee := unwrapExpr(n.ChildByFieldName(`function`))
		if kind(callee) == `member_expression` {
			prop := f.text(callee.ChildByFieldName(`property`))
			if prop == `registerTool` || prop == `tool` {
				out = append(out, n)
			}
		}
	})
	return out
}

func (f *sourceFile) extFBIsBindRegister(arg *sitter.Node, idx *extFBIndex) bool {
	n := unwrapExpr(arg)
	for i := 0; i < 8 && kind(n) == `identifier`; i++ {
		if v, ok := idx.consts[f.text(n)]; ok {
			n = unwrapExpr(v)
			continue
		}
		break
	}
	if kind(n) != `call_expression` {
		return false
	}
	callee := unwrapExpr(n.ChildByFieldName(`function`))
	if kind(callee) != `member_expression` || f.text(callee.ChildByFieldName(`property`)) != `bind` {
		return false
	}
	obj := unwrapExpr(callee.ChildByFieldName(`object`))
	if kind(obj) != `member_expression` {
		return false
	}
	prop := f.text(obj.ChildByFieldName(`property`))
	return prop == `registerTool` || prop == `tool`
}

func (f *sourceFile) extFBBoundTools(idx *extFBIndex) int {
	if !strings.Contains(idx.src, `.bind(`) || !strings.Contains(idx.src, `registerTool`) {
		return 0
	}
	type cand struct {
		call        *sitter.Node
		fn          *sitter.Node
		paramIdx    int
		nameStr     *string
		nameNode    *sitter.Node
		descNode    *sitter.Node
		titleNode   *sitter.Node
		schemaNode  *sitter.Node
		annNode     *sitter.Node
		handlerNode *sitter.Node
	}
	var cands []cand
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if kind(n) != `call_expression` {
			return
		}
		callee := unwrapExpr(n.ChildByFieldName(`function`))
		if kind(callee) != `identifier` {
			return
		}
		calleeName := f.text(callee)
		fn := f.extFBEnclosingFunction(n)
		if fn == nil {
			return
		}
		params := f.extFBParamNames(fn)
		pIdx := -1
		for i, p := range params {
			if p == calleeName {
				pIdx = i
				break
			}
		}
		if pIdx < 0 {
			return
		}
		args := f.extFBCollectArgs(n)
		if len(args) < 2 {
			return
		}
		nameStr := f.extFBStringVal(args[0], idx)
		if nameStr == nil {
			return
		}
		cfg := unwrapExpr(args[1])
		if kind(cfg) != `object` {
			return
		}
		cf := f.object(cfg).values
		if cf[`description`] == nil && cf[`inputSchema`] == nil {
			return
		}
		cands = append(cands, cand{call: n, fn: fn, paramIdx: pIdx, nameStr: nameStr, nameNode: args[0], descNode: cf[`description`], titleNode: cf[`title`], schemaNode: cf[`inputSchema`], annNode: cf[`annotations`], handlerNode: args[len(args)-1]})
	})
	if len(cands) == 0 {
		return 0
	}
	count := 0
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if kind(n) != `call_expression` {
			return
		}
		callee := unwrapExpr(n.ChildByFieldName(`function`))
		if kind(callee) != `identifier` {
			return
		}
		fnNode, ok := idx.funcs[f.text(callee)]
		if !ok {
			return
		}
		args := f.extFBCollectArgs(n)
		for _, c := range cands {
			if c.fn.Id() != fnNode.Id() || c.paramIdx >= len(args) {
				continue
			}
			if f.extFBIsBindRegister(args[c.paramIdx], idx) {
				f.extFBEmit(c.call, c.nameNode, c.nameStr, c.descNode, c.titleNode, c.schemaNode, c.annNode, c.handlerNode)
				count++
			}
		}
	})
	return count
}

func (f *sourceFile) extFBObjectContextOK(objNode *sitter.Node, idx *extFBIndex) bool {
	parent := objNode.Parent()
	if parent == nil {
		return false
	}
	if kind(parent) == `array` {
		arrParent := parent.Parent()
		if arrParent == nil {
			return false
		}
		switch kind(arrParent) {
		case `return_statement`:
			fn := f.extFBEnclosingFunction(parent)
			if fn == nil {
				return false
			}
			name := f.extFBFunctionName(fn, idx)
			return name != `` && strings.Count(idx.src, name) >= 2
		case `variable_declarator`:
			decl := arrParent.Parent()
			if decl == nil || kind(decl.ChildByFieldName(`kind`)) != `const` {
				return false
			}
			nameNode := arrParent.ChildByFieldName(`name`)
			return kind(nameNode) == `identifier` && strings.Count(idx.src, f.text(nameNode)) >= 2
		case `arguments`:
			return true
		}
		return false
	}
	if kind(parent) == `arguments` {
		call := parent.Parent()
		if kind(call) != `call_expression` {
			return false
		}
		callee := unwrapExpr(call.ChildByFieldName(`function`))
		if kind(callee) == `member_expression` {
			prop := f.text(callee.ChildByFieldName(`property`))
			return prop == `registerTool` || prop == `tool` || prop == `addTool` || strings.Contains(strings.ToLower(prop), `register`)
		}
		if kind(callee) == `identifier` {
			return strings.Contains(strings.ToLower(f.text(callee)), `register`)
		}
	}
	return false
}

func (f *sourceFile) extFBObjectTools(idx *extFBIndex) int {
	if !f.extFBFileHasToolContext(idx) {
		return 0
	}
	count := 0
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if kind(n) != `object` || !f.extFBObjectContextOK(n, idx) {
			return
		}
		fields := f.extFBObjectFields(n, idx)
		if fields == nil {
			return
		}
		nameNode := fields[`name`]
		nameStr := f.extFBStringVal(nameNode, idx)
		if nameStr == nil {
			return
		}
		descNode := fields[`description`]
		titleNode := fields[`title`]
		if descNode == nil && titleNode == nil {
			return
		}
		handlerNode := fields[`handler`]
		if handlerNode == nil {
			handlerNode = fields[`execute`]
		}
		toolNode := fields[`tool`]
		if handlerNode == nil && toolNode == nil {
			return
		}
		schemaNode := fields[`inputSchema`]
		if schemaNode == nil {
			schemaNode = fields[`schema`]
		}
		if schemaNode == nil {
			schemaNode = fields[`inputShape`]
		}
		annNode := fields[`annotations`]
		if toolNode != nil {
			if schemaNode == nil {
				schemaNode = f.extFBMemberField(toolNode, `inputShape`, idx)
				if schemaNode == nil {
					schemaNode = f.extFBMemberField(toolNode, `inputSchema`, idx)
				}
			}
			if handlerNode == nil {
				handlerNode = f.extFBMemberField(toolNode, `handler`, idx)
			}
		}
		f.extFBEmit(n, nameNode, nameStr, descNode, titleNode, schemaNode, annNode, handlerNode)
		count++
	})
	return count
}

func (f *sourceFile) extFBClassRegistered(idx *extFBIndex, className string) bool {
	needle := "new " + className
	for start := 0; start < len(idx.src); {
		i := strings.Index(idx.src[start:], needle)
		if i < 0 {
			break
		}
		pos := start + i
		lo := pos - 80
		if lo < 0 {
			lo = 0
		}
		window := strings.ToLower(idx.src[lo:pos])
		if strings.Contains(window, "register") || strings.Contains(window, "addtool") {
			return true
		}
		start = pos + len(needle)
	}
	isNewOfClass := func(n *sitter.Node) bool {
		if n == nil {
			return false
		}
		n = unwrapExpr(n)
		if kind(n) != `new_expression` {
			return false
		}
		ctor := unwrapExpr(n.ChildByFieldName(`constructor`))
		return ctor != nil && f.text(ctor) == className
	}
	containsNew := func(root *sitter.Node) bool {
		found := false
		extFBWalk(root, 0, func(m *sitter.Node) {
			if isNewOfClass(m) {
				found = true
			}
		})
		return found
	}
	containsIdent := func(root *sitter.Node, names map[string]bool) bool {
		found := false
		extFBWalk(root, 0, func(m *sitter.Node) {
			if kind(m) == `identifier` && names[f.text(m)] {
				found = true
			}
		})
		return found
	}
	calleeName := func(call *sitter.Node) string {
		if call == nil {
			return ""
		}
		callee := unwrapExpr(call.ChildByFieldName(`function`))
		if kind(callee) == `member_expression` {
			return f.text(callee.ChildByFieldName(`property`))
		}
		if kind(callee) == `identifier` {
			return f.text(callee)
		}
		return ""
	}
	isRegisterCall := func(call *sitter.Node) bool {
		ln := strings.ToLower(calleeName(call))
		return strings.Contains(ln, "register") || ln == "addtool" || ln == "add"
	}
	vars := make(map[string]bool)
	holders := make(map[string]bool)
	directFound := false
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if isNewOfClass(n) {
			for p := n.Parent(); p != nil && kind(p) != `program`; p = p.Parent() {
				if kind(p) == `call_expression` && isRegisterCall(p) {
					directFound = true
				}
			}
		}
		if kind(n) == `variable_declarator` {
			if nn := n.ChildByFieldName(`name`); kind(nn) == `identifier` {
				v := n.ChildByFieldName(`value`)
				if isNewOfClass(v) {
					vars[f.text(nn)] = true
				}
				if v != nil && containsNew(v) {
					holders[f.text(nn)] = true
				}
			}
		}
	})
	if directFound {
		return true
	}
	found := false
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if found || kind(n) != `call_expression` || !isRegisterCall(n) {
			return
		}
		args := n.ChildByFieldName(`arguments`)
		if args != nil && (containsIdent(args, vars) || containsIdent(args, holders)) {
			found = true
		}
	})
	if found {
		return true
	}
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if found {
			return
		}
		if kind(n) == `for_in_statement` || kind(n) == `for_statement` {
			right := n.ChildByFieldName(`right`)
			if right == nil {
				right = n.ChildByFieldName(`initializer`)
			}
			if right != nil && containsIdent(right, holders) {
				if body := n.ChildByFieldName(`body`); body != nil {
					extFBWalk(body, 0, func(m *sitter.Node) {
						if kind(m) == `call_expression` && isRegisterCall(m) {
							found = true
						}
					})
				}
			}
			return
		}
		if kind(n) != `call_expression` {
			return
		}
		callee := unwrapExpr(n.ChildByFieldName(`function`))
		if kind(callee) != `member_expression` {
			return
		}
		prop := f.text(callee.ChildByFieldName(`property`))
		if prop != `forEach` && prop != `map` {
			return
		}
		obj := callee.ChildByFieldName(`object`)
		if obj == nil || !containsIdent(obj, holders) {
			return
		}
		if args := n.ChildByFieldName(`arguments`); args != nil {
			extFBWalk(args, 0, func(m *sitter.Node) {
				if kind(m) == `call_expression` && isRegisterCall(m) {
					found = true
				}
			})
		}
	})
	return found
}

func (f *sourceFile) extFBClassTools(idx *extFBIndex) int {
	if !f.extFBFileHasToolContext(idx) {
		return 0
	}
	count := 0
	for className, classNode := range idx.classes {
		if !strings.Contains(className, `Tool`) || !f.extFBClassRegistered(idx, className) || !strings.Contains(f.text(classNode), `extends`) {
			continue
		}
		fields, methods := f.extFBClassFields(classNode)
		nameNode := fields[`name`]
		nameStr := f.extFBStringVal(nameNode, idx)
		if nameStr == nil || fields[`description`] == nil {
			continue
		}
		schemaNode := fields[`inputSchema`]
		if schemaNode == nil {
			schemaNode = fields[`schema`]
		}
		var handlerNode *sitter.Node
		if h, ok := methods[`handler`]; ok {
			handlerNode = h
		} else if h, ok := methods[`execute`]; ok {
			handlerNode = h
		} else if fields[`handler`] != nil {
			handlerNode = fields[`handler`]
		} else if fields[`execute`] != nil {
			handlerNode = fields[`execute`]
		}
		if schemaNode == nil && handlerNode == nil {
			continue
		}
		f.extFBEmit(classNode, nameNode, nameStr, fields[`description`], fields[`title`], schemaNode, fields[`annotations`], handlerNode)
		count++
	}
	return count
}

func (f *sourceFile) extFBDynamicTools(idx *extFBIndex) int {
	count := 0
	extFBWalk(f.rootNode, 0, func(n *sitter.Node) {
		if count > 0 || kind(n) != `for_in_statement` {
			return
		}
		fn := f.extFBEnclosingFunction(n)
		if fn == nil {
			return
		}
		params := f.extFBParamNames(fn)
		if len(params) < 2 {
			return
		}
		iterable := unwrapExpr(n.ChildByFieldName(`right`))
		if kind(iterable) != `identifier` {
			return
		}
		iterName := f.text(iterable)
		iterIdx := -1
		for i, p := range params {
			if p == iterName {
				iterIdx = i
			}
		}
		if iterIdx < 0 {
			return
		}
		body := n.ChildByFieldName(`body`)
		if body == nil {
			return
		}
		templateVar := ``
		hasTemplate := false
		extFBWalkNoNested(body, 0, func(m *sitter.Node) {
			if kind(m) == `variable_declarator` {
				v := unwrapExpr(m.ChildByFieldName(`value`))
				if kind(v) == `template_string` && strings.Contains(f.text(v), `${`) {
					hasTemplate = true
					if nn := m.ChildByFieldName(`name`); kind(nn) == `identifier` {
						templateVar = f.text(nn)
					}
				}
			}
		})
		if !hasTemplate || templateVar == `` {
			return
		}
		for _, call := range f.extFBFindRegisterCalls(body) {
			callee := unwrapExpr(call.ChildByFieldName(`function`))
			recv := unwrapExpr(callee.ChildByFieldName(`object`))
			if kind(recv) != `identifier` {
				continue
			}
			recvIsParam := false
			for _, p := range params {
				if p == f.text(recv) {
					recvIsParam = true
				}
			}
			if !recvIsParam {
				continue
			}
			args := f.extFBCollectArgs(call)
			if len(args) < 3 {
				continue
			}
			first := unwrapExpr(args[0])
			if kind(first) != `identifier` || f.text(first) != templateVar {
				continue
			}
			fnName := f.extFBFunctionName(fn, idx)
			if fnName == `` {
				continue
			}
			found := false
			extFBWalk(f.rootNode, 0, func(m *sitter.Node) {
				if found || kind(m) != `call_expression` {
					return
				}
				cal := unwrapExpr(m.ChildByFieldName(`function`))
				if kind(cal) != `identifier` || f.text(cal) != fnName {
					return
				}
				cargs := f.extFBCollectArgs(m)
				if iterIdx >= len(cargs) {
					return
				}
				arr := unwrapExpr(cargs[iterIdx])
				if kind(arr) == `array` && childCount(arr) == 0 {
					found = true
				}
			})
			if !found {
				continue
			}
			var descNode, titleNode, schemaNode, annNode, handlerNode *sitter.Node
			cfg := unwrapExpr(args[1])
			if kind(cfg) == `object` {
				cf := f.object(cfg).values
				descNode = cf[`description`]
				titleNode = cf[`title`]
				schemaNode = cf[`inputSchema`]
				annNode = cf[`annotations`]
			}
			handlerNode = args[len(args)-1]
			if kind(unwrapExpr(handlerNode)) == `identifier` {
				if v, ok := idx.consts[f.text(unwrapExpr(handlerNode))]; ok {
					handlerNode = v
				}
			}
			f.extFBEmit(call, args[0], nil, descNode, titleNode, schemaNode, annNode, handlerNode)
			count++
			break
		}
	})
	return count
}
