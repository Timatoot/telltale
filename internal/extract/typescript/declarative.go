package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type identityExport struct {
	local    bool
	imported importRef
}

type pendingDeclarativeTool struct {
	site model.Location
	expr *toolListExpr
}

func (f *sourceFile) identityFunctionParam(fn *sitter.Node) (string, bool) {
	if fn == nil || f.mutatedFns[fn.Id()] {
		return "", false
	}
	switch fn.Kind() {
	case "function_declaration", "function_expression", "arrow_function":
	default:
		return "", false
	}
	if hasToken(fn, "async") || hasToken(fn, "*") {
		return "", false
	}
	var params []*sitter.Node
	if single := fn.ChildByFieldName("parameter"); single != nil {
		params = append(params, single)
	} else if list := fn.ChildByFieldName("parameters"); list != nil {
		for p := range children(list) {
			params = append(params, p)
		}
	}
	if len(params) != 1 {
		return "", false
	}
	param := params[0]
	for depth := 0; depth < 8 && param != nil; depth++ {
		switch param.Kind() {
		case "required_parameter", "optional_parameter":
			param = param.ChildByFieldName("pattern")
		case "identifier":
			name := f.text(param)
			if name == "" {
				return "", false
			}
			return name, f.identityReturnsParam(fn, name)
		default:
			return "", false
		}
	}
	return "", false
}

func (f *sourceFile) identityReturnsParam(fn *sitter.Node, name string) bool {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	if kind(body) != "statement_block" {
		id := unwrapExpr(body)
		return kind(id) == "identifier" && f.text(id) == name
	}
	var stmt *sitter.Node
	count := 0
	for child := range children(body) {
		count++
		stmt = child
		if count > 1 {
			return false
		}
	}
	if count != 1 || kind(stmt) != "return_statement" {
		return false
	}
	id := unwrapExpr(first(stmt))
	return kind(id) == "identifier" && f.text(id) == name
}

func (f *sourceFile) isIdentityFunction(fn *sitter.Node) bool {
	_, ok := f.identityFunctionParam(fn)
	return ok
}

func (f *sourceFile) recordIdentityExport(name string, node *sitter.Node, b binding) {
	if name == "" {
		return
	}
	if f.identityExports == nil {
		f.identityExports = make(map[string]identityExport)
	}
	if b.mutable {
		f.identityExports[name] = identityExport{}
		return
	}
	var fn *sitter.Node
	switch {
	case b.handler != nil:
		fn = b.handler
	case b.constant != nil && isFunction(unwrapExpr(b.constant)):
		fn = unwrapExpr(b.constant)
	case node != nil && isFunction(unwrapExpr(node)):
		fn = unwrapExpr(node)
	}
	if fn != nil && f.isIdentityFunction(fn) {
		f.identityExports[name] = identityExport{local: true}
		return
	}
	if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
		f.identityExports[name] = identityExport{imported: b.ref}
		return
	}
	f.identityExports[name] = identityExport{}
}

func (m *moduleSummary) isIdentityHelperExport(index moduleIndex, ref importRef, stack []importRef, depth int) bool {
	if m == nil || m.remaining < 0 || depth > maxRouterDepth+1 {
		return false
	}
	m.remaining -= 16
	if m.remaining < 0 {
		return false
	}
	if ref.file == "" || ref.name == "" || ref.name == "*" {
		return false
	}
	mod := index[ref.file]
	if mod == nil || slices.Contains(stack, ref) {
		return false
	}
	next := make([]importRef, len(stack), len(stack)+1)
	copy(next, stack)
	next = append(next, ref)
	if exp, ok := mod.identityExports[ref.name]; ok {
		if exp.local {
			return true
		}
		if exp.imported.file != "" {
			return m.isIdentityHelperExport(index, exp.imported, next, depth+1)
		}
		return false
	}
	if ref.name == "default" {
		return false
	}
	found := false
	for _, star := range mod.stars {
		if m.isIdentityHelperExport(index, importRef{file: star, name: ref.name}, next, depth+1) {
			if found {
				return false
			}
			found = true
		}
	}
	return found
}

func (m *moduleSummary) identityRefsValid(index moduleIndex, refs []importRef) bool {
	for _, ref := range refs {
		if !m.isIdentityHelperExport(index, ref, nil, 0) {
			return false
		}
	}
	return true
}

func (f *sourceFile) importedCalleeRef(callee *sitter.Node) importRef {
	callee = unwrapExpr(callee)
	if callee == nil {
		return importRef{}
	}
	if ref := f.importRefs[callee.Id()]; ref.file != "" && ref.name != "" && ref.name != "*" {
		return ref
	}
	return importRef{}
}

func (f *sourceFile) unwrapToolValue(n *sitter.Node, allowImported, resolveConsts bool) (*sitter.Node, []importRef) {
	var refs []importRef
	for depth := 0; depth < maxConstDepth && n != nil; depth++ {
		if resolveConsts {
			u := unwrapExpr(n)
			if kind(u) == "identifier" || kind(u) == "shorthand_property_identifier" {
				if v := f.constantValue(u); v != nil && v.Id() != u.Id() {
					n = v
					continue
				}
			}
		}
		n = unwrapExpr(n)
		if n == nil {
			break
		}
		if kind(n) != "call_expression" {
			break
		}
		if f.objectFreezeCalls[n.Id()] {
			arg := onlyArgument(n.ChildByFieldName("arguments"))
			if arg == nil {
				break
			}
			n = arg
			continue
		}
		if target := f.callTargets[n.Id()]; target != nil && f.isIdentityFunction(target) {
			arg := onlyArgument(n.ChildByFieldName("arguments"))
			if arg == nil {
				break
			}
			n = arg
			continue
		}
		if allowImported {
			callee := unwrapExpr(n.ChildByFieldName("function"))
			if ref := f.importedCalleeRef(callee); ref.file != "" {
				arg := onlyArgument(n.ChildByFieldName("arguments"))
				if arg == nil {
					break
				}
				refs = append(refs, ref)
				n = arg
				continue
			}
		}
		break
	}
	return n, refs
}

type declarativeMapStatus uint8

const (
	declMapFailed declarativeMapStatus = iota
	declMapEnqueued
	declMapNonTool
)

func hasToolDescriptorField(obj fields) bool {
	for _, key := range []string{
		"description",
		"inputSchema", "schema", "parameters", "params", "shape",
		"handler", "execute", "callback", "fn", "run", "call", "createHandler",
		"annotations", "title",
	} {
		if obj.values[key] != nil {
			return true
		}
	}
	return false
}

func (f *sourceFile) isToolHelperCall(call *sitter.Node, trail constTrail) bool {
	if kind(call) != "call_expression" {
		return false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	calleeName := ""
	switch kind(callee) {
	case "identifier":
		calleeName = f.text(callee)
	case "member_expression":
		calleeName = f.text(callee.ChildByFieldName("property"))
	}
	if calleeName == "tool" || calleeName == "defineTool" {
		return true
	}
	for arg := range children(call.ChildByFieldName("arguments")) {
		if kind(arg) == "spread_element" {
			continue
		}
		if f.isToolMapEntryLike(arg, trail) {
			return true
		}
	}
	return false
}

func (f *sourceFile) isToolMapEntryLike(n *sitter.Node, trail constTrail) bool {
	if n == nil || f.remaining < 0 {
		return false
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" {
		return true
	}
	if resolved == nil {
		return false
	}
	usedIdentity := false
	cur := resolved
	for depth := 0; depth < maxConstDepth && cur != nil; depth++ {
		if nextTrail.count < len(nextTrail.ids) {
			u := unwrapExpr(cur)
			if kind(u) == "identifier" || kind(u) == "shorthand_property_identifier" {
				if v, _, nt := f.resolveConstOrImport(u, nextTrail); v != nil && v.Id() != u.Id() {
					cur = v
					nextTrail = nt
					continue
				}
			}
		}
		cur = unwrapExpr(cur)
		if cur == nil || kind(cur) != "call_expression" {
			break
		}
		if f.objectFreezeCalls[cur.Id()] {
			arg := onlyArgument(cur.ChildByFieldName("arguments"))
			if arg == nil {
				break
			}
			cur = arg
			continue
		}
		if target := f.callTargets[cur.Id()]; target != nil && f.isIdentityFunction(target) {
			arg := onlyArgument(cur.ChildByFieldName("arguments"))
			if arg == nil {
				break
			}
			usedIdentity = true
			cur = arg
			continue
		}
		callee := unwrapExpr(cur.ChildByFieldName("function"))
		if iref := f.importedCalleeRef(callee); iref.file != "" {
			arg := onlyArgument(cur.ChildByFieldName("arguments"))
			if arg == nil {
				break
			}
			usedIdentity = true
			cur = arg
			continue
		}
		break
	}
	cur = unwrapExpr(cur)
	if kind(cur) == "object" {
		if f.mutated[cur.Id()] {
			return true
		}
		obj := f.object(cur)
		if !obj.complete {
			return true
		}
		return usedIdentity || hasToolDescriptorField(obj)
	}
	if usedIdentity {
		return true
	}
	if kind(cur) == "call_expression" {
		return f.isToolHelperCall(cur, nextTrail)
	}
	return false
}

func (f *sourceFile) hasDeclarativeToolSignal(obj fields) bool {
	for _, key := range slices.Sorted(maps.Keys(obj.values)) {
		if f.remaining < 0 {
			return false
		}
		if f.isToolMapEntryLike(obj.values[key], constTrail{}) {
			return true
		}
	}
	return false
}

func (f *sourceFile) buildToolObjectMapExpr(n *sitter.Node, trail constTrail, depth int, loc model.Location) *toolListExpr {
	if n == nil || depth > maxToolListDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" || resolved == nil {
		return nil
	}
	resolved, wrapperRefs := f.unwrapToolValue(resolved, true, true)
	if kind(resolved) != "object" || f.mutated[resolved.Id()] {
		return nil
	}
	entries, ok := f.objectWithComputedKeys(resolved, nextTrail, 0)
	if !ok || len(entries) == 0 {
		return nil
	}
	if len(entries) > maxStaticListItems {
		return &toolListExpr{kind: toolListArray, opaque: true, location: loc}
	}
	elements := make([]toolListElement, 0, len(entries))
	for _, entry := range entries {
		if f.remaining < 0 {
			return nil
		}
		if !f.isToolMapEntryLike(entry.value, nextTrail) {
			return nil
		}
		desc := f.buildToolDesc(entry.value, nextTrail, min(depth+1, maxConstDepth-1), false)
		if desc == nil {
			return nil
		}
		if entry.keyExpr != nil {
			desc.name = nil
			desc.nameExpr = entry.keyExpr
		} else {
			name := entry.key
			desc.name = &name
			desc.nameExpr = nil
		}
		subLoc := desc.location
		if subLoc.Path == "" {
			subLoc = loc
		}
		sub := &toolListExpr{kind: toolListItem, desc: desc, location: subLoc, identityRefs: desc.identityRefs}
		elements = append(elements, toolListElement{expr: sub, location: subLoc})
	}
	return &toolListExpr{kind: toolListArray, elements: elements, location: loc, identityRefs: wrapperRefs}
}

func (f *sourceFile) ftEnqueueDeclarativeMapStatus(toolsNode *sitter.Node, seen map[uintptr]bool) declarativeMapStatus {
	if toolsNode == nil || f.remaining < 0 {
		return declMapFailed
	}
	if seen != nil {
		if seen[toolsNode.Id()] {
			return declMapEnqueued
		}
		seen[toolsNode.Id()] = true
	}
	raw := f.constantValue(toolsNode)
	if raw == nil {
		return declMapFailed
	}
	unwrapped, _ := f.unwrapToolValue(raw, false, true)
	switch kind(unwrapped) {
	case "array":
		expr := f.buildToolListExpr(toolsNode, constTrail{}, 0, false)
		if expr == nil {
			return declMapFailed
		}
		f.remaining -= 48
		if f.remaining < 0 {
			return declMapFailed
		}
		f.pendingDeclarative = append(f.pendingDeclarative, pendingDeclarativeTool{
			site: *f.location(toolsNode),
			expr: expr,
		})
		return declMapEnqueued
	case "object":
		if f.mutated[unwrapped.Id()] {
			return declMapFailed
		}
		obj := f.object(unwrapped)
		if obj.complete {
			if len(obj.values) == 0 {
				return declMapEnqueued
			}
			if !f.hasDeclarativeToolSignal(obj) {
				return declMapNonTool
			}
		}
		expr := f.buildToolObjectMapExpr(toolsNode, constTrail{}, 0, *f.location(toolsNode))
		if expr == nil {
			f.siteGap(toolsNode, "unresolved_registration")
			return declMapFailed
		}
		f.remaining -= 48
		if f.remaining < 0 {
			return declMapFailed
		}
		f.pendingDeclarative = append(f.pendingDeclarative, pendingDeclarativeTool{
			site: *f.location(toolsNode),
			expr: expr,
		})
		return declMapEnqueued
	default:
		if kind(unwrapped) == "call_expression" {
			if expr := f.buildToolListExpr(toolsNode, constTrail{}, 0, false); expr != nil {
				f.remaining -= 48
				if f.remaining >= 0 {
					f.pendingDeclarative = append(f.pendingDeclarative, pendingDeclarativeTool{
						site: *f.location(toolsNode),
						expr: expr,
					})
					return declMapEnqueued
				}
			}
		}
		return declMapFailed
	}
}

func (f *sourceFile) ftEnqueueDeclarativeMap(toolsNode *sitter.Node, seen map[uintptr]bool) bool {
	return f.ftEnqueueDeclarativeMapStatus(toolsNode, seen) == declMapEnqueued
}

func (f *sourceFile) isServerFactoryFunction(fn *sitter.Node) bool {
	if fn == nil {
		return false
	}
	roles := []role{f.factoryRole(fn)}
	if summary, ok := f.factories[fn.Id()]; ok {
		roles = append(roles, summary.annotation, summary.inferred)
	}
	for _, r := range roles {
		if isServerCtorRole(r) || isServerInstanceRole(r) {
			return true
		}
	}
	return false
}

func (f *sourceFile) ftProcessServerConfigCall(node *sitter.Node, seen map[uintptr]bool) {
	if node == nil || f.remaining < 0 {
		return
	}
	switch node.Kind() {
	case "new_expression":
		if !f.serverNewExprs[node.Id()] {
			return
		}
	case "call_expression":
		target := f.callTargets[node.Id()]
		if target == nil || !f.isServerFactoryFunction(target) {
			return
		}
	default:
		return
	}
	args := node.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			continue
		}
		objNode, _ := f.unwrapToolValue(arg, false, true)
		if kind(objNode) != "object" || f.mutated[objNode.Id()] {
			continue
		}
		obj := f.object(objNode)
		if !obj.complete {
			continue
		}
		toolsNode := obj.values["tools"]
		if toolsNode == nil {
			continue
		}
		f.ftEnqueueDeclarativeMap(toolsNode, seen)
	}
}
