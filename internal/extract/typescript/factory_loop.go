package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func (f *sourceFile) ftToolObjectFields(n *sitter.Node) (fields, bool) {
	if n == nil {
		return fields{}, false
	}
	resolved := f.constantValue(n)
	if resolved == nil {
		return fields{}, false
	}
	resolved, _ = f.unwrapToolValue(resolved, false, false)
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
	if obj.values["shape"] != nil {
		return "shape"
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
				if name := f.constString(nameNode); name != nil && *name != "" {
					t := f.newToolExpr(call, nameNode, name)
					t.ServerID = tsServerGroupID(reg.instance, f.path)
					f.readConfig(&t, obj, ftSchemaField(obj), false)
					hb := reg.handler
					if hb.handler == nil && hb.ref.file == "" && hb.handlerObj == nil {
						if len(args) >= 2 {
							hb = f.value(args[1], nil)
						}
						if hb.handler == nil && hb.ref.file == "" && hb.handlerObj == nil {
							if hr, ok := f.descriptorHandlerRef(obj, constTrail{}, 0); ok {
								f.result.Tools = append(f.result.Tools, t)
								f.targets[len(f.result.Tools)-1] = hr
								return
							}
						}
					}
					if hb.handler != nil || hb.ref.file != "" || hb.handlerObj != nil {
						f.targets[len(f.result.Tools)] = f.handlerReference(hb)
					}
					f.result.Tools = append(f.result.Tools, t)
					return
				}
			}
		}
	}
	f.register(call, reg.method, reg.handler, reg.instance)
}

func (f *sourceFile) ftRegisterAddTool(reg registration) bool {
	call := reg.call
	argsNode := call.ChildByFieldName("arguments")
	var args []*sitter.Node
	for a := range children(argsNode) {
		args = append(args, a)
	}
	if len(args) >= 2 {
		if name := f.constString(args[0]); name != nil && *name != "" {
			t := f.newToolExpr(call, args[0], name)
			t.ServerID = tsServerGroupID(reg.instance, f.path)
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
			return true
		}
	}
	if len(args) == 0 {
		return true
	}
	if obj, ok := f.ftToolObjectFields(args[0]); ok {
		nameNode := obj.values["name"]
		if name := f.constString(nameNode); name != nil && *name != "" {
			t := f.newToolExpr(call, nameNode, name)
			t.ServerID = tsServerGroupID(reg.instance, f.path)
			f.readConfig(&t, obj, ftSchemaField(obj), false)
			f.targets[len(f.result.Tools)] = f.handlerReference(reg.handler)
			f.result.Tools = append(f.result.Tools, t)
			return true
		}
	}
	return false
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
		b, _ := f.unwrapToolValue(body, false, true)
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
			v, _ := f.unwrapToolValue(first(n), false, true)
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
	return f.ftResolveStaticArrayDepth(n, 0)
}

func (f *sourceFile) ftResolveStaticArrayDepth(n *sitter.Node, depth int) ([]*sitter.Node, bool) {
	return f.ftResolveStaticArrayInner(n, depth, 0)
}

func (f *sourceFile) ftResolveStaticArrayInner(n *sitter.Node, depth, factoryDepth int) ([]*sitter.Node, bool) {
	if n == nil || depth > maxToolListDepth || f.remaining < 0 {
		return nil, false
	}
	u := unwrapExpr(n)
	if kind(u) == "identifier" {
		resolved := f.constantValue(u)
		if resolved == nil {
			return nil, false
		}
		u = unwrapExpr(resolved)
	}
	switch kind(u) {
	case "call_expression":
		if f.objectFreezeCalls[u.Id()] {
			arg := onlyArgument(u.ChildByFieldName("arguments"))
			if arg == nil {
				return nil, false
			}
			return f.ftResolveStaticArrayInner(arg, depth+1, factoryDepth)
		}
		fn := unwrapExpr(u.ChildByFieldName("function"))
		if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "concat" {
			elems, ok := f.ftResolveStaticArrayInner(fn.ChildByFieldName("object"), depth+1, factoryDepth)
			if !ok {
				return nil, false
			}
			for arg := range children(u.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" {
					return nil, false
				}
				sub, ok := f.ftResolveStaticArrayInner(arg, depth+1, factoryDepth)
				if !ok || len(elems)+len(sub) > maxStaticListItems {
					return nil, false
				}
				elems = append(elems, sub...)
			}
			return elems, true
		}
		target := f.callTargets[u.Id()]
		if target == nil {
			target = f.resolveProjectionFunction(fn)
		}
		if target == nil || !isFunction(target) || f.mutated[target.Id()] || f.mutatedFns[target.Id()] || factoryDepth >= maxConstDepth {
			return nil, false
		}
		returns, ok := f.functionReturnExprs(target)
		if !ok || len(returns) == 0 {
			return nil, false
		}
		var elems []*sitter.Node
		for _, ret := range returns {
			sub, ok := f.ftResolveStaticArrayInner(ret, depth+1, factoryDepth+1)
			if !ok || len(elems)+len(sub) > maxStaticListItems {
				return nil, false
			}
			elems = append(elems, sub...)
		}
		return elems, true
	case "ternary_expression":
		if f.mutated[u.Id()] {
			return nil, false
		}
		consequence := u.ChildByFieldName("consequence")
		alternative := u.ChildByFieldName("alternative")
		if consequence == nil || alternative == nil {
			return nil, false
		}
		left, ok := f.ftResolveStaticArrayInner(consequence, depth+1, factoryDepth)
		if !ok {
			return nil, false
		}
		right, ok := f.ftResolveStaticArrayInner(alternative, depth+1, factoryDepth)
		if !ok {
			return nil, false
		}
		if len(left)+len(right) > maxStaticListItems {
			return nil, false
		}
		elems := make([]*sitter.Node, 0, len(left)+len(right))
		elems = append(elems, left...)
		elems = append(elems, right...)
		return elems, true
	case "array":
		if f.mutated[u.Id()] {
			return nil, false
		}
		var elems []*sitter.Node
		for c := range children(u) {
			if kind(c) == "spread_element" {
				sub, ok := f.ftResolveStaticArrayInner(first(c), depth+1, factoryDepth)
				if !ok || len(elems)+len(sub) > maxStaticListItems {
					return nil, false
				}
				elems = append(elems, sub...)
				continue
			}
			if len(elems) >= maxStaticListItems {
				return nil, false
			}
			elems = append(elems, c)
		}
		return elems, true
	default:
		return nil, false
	}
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
	var hr handlerRef
	hasHR := false
	if hasObj {
		hr, hasHR = f.descriptorHandlerRef(obj, constTrail{}, 0)
	}
	if !hasHR && handlerNode != nil {
		hb := f.value(handlerNode, nil)
		if hb.handler != nil || hb.ref.file != "" || hb.handlerObj != nil {
			hr, hasHR = f.handlerReference(hb), true
		}
	}
	f.result.Tools = append(f.result.Tools, t)
	if hasHR {
		f.targets[len(f.result.Tools)-1] = hr
	}
	existing[*name] = true
	return true
}

func (f *sourceFile) ftTryToolElement(elem *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool) {
	f.ftTryToolElementDepth(elem, localFns, existing, 0, make(map[uintptr]bool))
}

func (f *sourceFile) ftTryToolElementDepth(elem *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, depth int, seen map[uintptr]bool) {
	if elem == nil || depth > maxToolListDepth || f.remaining <= 0 {
		return
	}
	u := unwrapExpr(elem)
	if u == nil {
		return
	}
	if kind(u) == "identifier" {
		if resolved := f.constantValue(u); resolved != nil {
			resolved = unwrapExpr(resolved)
			if kind(resolved) == "ternary_expression" {
				u = resolved
			}
		}
	}
	if u == nil || seen[u.Id()] {
		return
	}
	seen[u.Id()] = true
	switch kind(u) {
	case "ternary_expression":
		if f.mutated[u.Id()] {
			return
		}
		if consequence := u.ChildByFieldName("consequence"); consequence != nil {
			f.ftTryToolElementDepth(consequence, localFns, existing, depth+1, seen)
		}
		if alternative := u.ChildByFieldName("alternative"); alternative != nil {
			f.ftTryToolElementDepth(alternative, localFns, existing, depth+1, seen)
		}
	case "object":
		obj := f.object(u)
		nameNode := obj.values["name"]
		name := f.constString(nameNode)
		if name == nil {
			return
		}
		handlerNode := descriptorHandlerNode(obj)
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
		handlerNode := descriptorHandlerNode(obj)
		f.ftAppendNamedTool(u, nameNode, name, obj, true, nil, handlerNode, existing)
	case "call_expression":
		if target := f.callTargets[u.Id()]; target != nil && f.isIdentityFunction(target) {
			if arg := onlyArgument(u.ChildByFieldName("arguments")); arg != nil {
				f.ftTryToolElementDepth(arg, localFns, existing, depth+1, seen)
			}
			return
		}
		callee := unwrapExpr(u.ChildByFieldName("function"))
		calleeName := ""
		switch kind(callee) {
		case "identifier":
			calleeName = f.text(callee)
		case "member_expression":
			calleeName = f.text(callee.ChildByFieldName("property"))
		default:
			return
		}
		fnNode, ok := localFns[calleeName]
		if !ok {
			return
		}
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
		handlerNode := descriptorHandlerNode(obj)
		f.ftAppendNamedTool(u, nameNode, name, obj, true, nil, handlerNode, existing)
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
	hasRegister := f.object(retObj).values["register"] != nil
	if !hasRegister {
		for c := range children(retObj) {
			if kind(c) == "method_definition" && f.text(c.ChildByFieldName("name")) == "register" {
				hasRegister = true
				break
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

func (f *sourceFile) ftProcessForLoop(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool) {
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
			if reg == nil || reg.deferred || reg.gap != "" {
				continue
			}
			line := int(call.StartPosition().Row) + 1
			if f.ftHasPendingLoopAt(line) {
				continue
			}
			for _, elem := range elems {
				f.ftTryToolElement(elem, localFns, existing)
			}
		case (prop == "registerTool" || prop == "tool") && len(args) >= 1 && f.ftIsLoopVarField(args[0], loopVar):
			reg := f.ftRegistrationForCall(call)
			if reg == nil || reg.deferred || reg.gap != "" {
				continue
			}
			line := int(call.StartPosition().Row) + 1
			if f.ftHasPendingLoopAt(line) {
				continue
			}
			for _, elem := range elems {
				f.ftTryToolElement(elem, localFns, existing)
			}
		}
	}
}

func (f *sourceFile) ftScanLoops(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, depth int) {
	if n == nil || depth > maxDepth || f.remaining < 0 {
		return
	}
	if kind(n) == "for_in_statement" {
		f.ftProcessForLoop(n, localFns, existing)
	}
	for c := range children(n) {
		f.ftScanLoops(c, localFns, existing, depth+1)
	}
}

type ftRegistrarTracker struct {
	fnNodes   map[uintptr]*sitter.Node
	succeeded map[uintptr]bool
	failed    map[uintptr]bool
}

func (f *sourceFile) ftSuppressRegistrarLoopGaps(fnNode *sitter.Node) {
	if fnNode == nil {
		return
	}
	for _, reg := range f.registrations {
		if reg.owner == nil || reg.owner.Id() != fnNode.Id() || reg.call == nil {
			continue
		}
		site := *f.location(reg.call)
		for i := range f.deferredRegs {
			if !sameCallSite(f.deferredRegs[i].site, site) || len(f.deferredRegs[i].staged.unresolvedRegistrations) == 0 {
				continue
			}
			kept := f.deferredRegs[i].staged.unresolvedRegistrations[:0]
			for _, u := range f.deferredRegs[i].staged.unresolvedRegistrations {
				if u.Reason == "loop_registration" {
					continue
				}
				kept = append(kept, u)
			}
			f.deferredRegs[i].staged.unresolvedRegistrations = kept
		}
		if len(f.result.UnresolvedRegistrations) > 0 {
			kept := f.result.UnresolvedRegistrations[:0]
			for _, u := range f.result.UnresolvedRegistrations {
				if u.Path == site.Path && u.Line == site.StartLine && u.Reason == "loop_registration" {
					continue
				}
				kept = append(kept, u)
			}
			f.result.UnresolvedRegistrations = kept
		}
	}
}

func (f *sourceFile) ftProcessRegistrarCall(call *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, seen map[uintptr]bool, tracker *ftRegistrarTracker) {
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
	if tracker != nil {
		tracker.fnNodes[fnNode.Id()] = fnNode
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
		if resolved == nil {
			continue
		}
		resolved = unwrapExpr(resolved)
		if kind(resolved) != "new_expression" || !f.serverNewExprs[resolved.Id()] {
			continue
		}
		if elems, ok := f.ftResolveStaticArray(toolsNode); ok {
			if len(elems) == 0 || len(elems) > 8 {
				continue
			}
			for _, elem := range elems {
				f.ftTryToolElement(elem, localFns, existing)
			}
			if tracker != nil {
				tracker.succeeded[fnNode.Id()] = true
			}
			return
		}
		if f.ftEnqueueDeclarativeMapStatus(toolsNode, seen) == declMapEnqueued {
			if tracker != nil {
				tracker.succeeded[fnNode.Id()] = true
			}
			return
		}
		if kind(unwrapExpr(f.constantValue(toolsNode))) == "call_expression" {
			if expr := f.buildToolListExpr(toolsNode, constTrail{}, 0, false); expr != nil {
				f.remaining -= 48
				if f.remaining >= 0 {
					f.pendingDeclarative = append(f.pendingDeclarative, pendingDeclarativeTool{
						site: *f.location(toolsNode),
						expr: expr,
					})
					if tracker != nil {
						tracker.succeeded[fnNode.Id()] = true
					}
					return
				}
			}
		}
	}
	if tracker != nil {
		tracker.failed[fnNode.Id()] = true
	}
}

func (f *sourceFile) ftScanCallSites(n *sitter.Node, localFns map[string]*sitter.Node, existing map[string]bool, seen map[uintptr]bool, tracker *ftRegistrarTracker, depth int) {
	if n == nil || depth > maxDepth || f.remaining < 0 {
		return
	}
	switch kind(n) {
	case "call_expression":
		f.ftProcessRegistrarCall(n, localFns, existing, seen, tracker)
		f.ftProcessServerConfigCall(n, seen)
	case "new_expression":
		f.ftProcessServerConfigCall(n, seen)
	}
	for c := range children(n) {
		f.ftScanCallSites(c, localFns, existing, seen, tracker, depth+1)
	}
}

func (f *sourceFile) ftMaterializeFactoryLoopTools() {
	if f.rootNode == nil || f.remaining < 0 {
		return
	}
	existing := f.ftExistingToolNames()
	localFns := f.ftCollectLocalFunctions(f.rootNode)
	seen := make(map[uintptr]bool)
	tracker := &ftRegistrarTracker{
		fnNodes:   make(map[uintptr]*sitter.Node),
		succeeded: make(map[uintptr]bool),
		failed:    make(map[uintptr]bool),
	}
	f.ftScanLoops(f.rootNode, localFns, existing, 0)
	f.ftScanCallSites(f.rootNode, localFns, existing, seen, tracker, 0)
	for _, fnID := range slices.Sorted(maps.Keys(tracker.succeeded)) {
		if !tracker.failed[fnID] {
			f.ftSuppressRegistrarLoopGaps(tracker.fnNodes[fnID])
		}
	}
}
