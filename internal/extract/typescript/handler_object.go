package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

const (
	maxHandlerObjectProps = 128
	maxReExports          = 4
)

type handlerObjectKind uint8

const (
	handlerObjNone handlerObjectKind = iota
	handlerObjFactory
	handlerObjConst
)

// handlerObjRef describes a handler selected from an exported object or a
// factory-returned object. It is pure Go and carries no CST pointers.
type handlerObjRef struct {
	kind      handlerObjectKind
	ref       importRef
	localFnID uint64
	prop      string
	initID    uintptr
}

type handlerFactoryReturn struct {
	expr *sitter.Node
	env  *scope
}

type handlerFactoryReturns struct {
	returns []handlerFactoryReturn
	bad     bool
}

func (f *sourceFile) recordHandlerFactoryReturn(fn, expr *sitter.Node, env *scope) {
	if fn == nil || !isFunction(fn) || f.remaining < 0 {
		return
	}
	if f.handlerFactoryReturns == nil {
		f.handlerFactoryReturns = make(map[uintptr]*handlerFactoryReturns)
	}
	rec := f.handlerFactoryReturns[fn.Id()]
	if rec == nil {
		rec = &handlerFactoryReturns{}
		f.handlerFactoryReturns[fn.Id()] = rec
	}
	if rec.bad {
		return
	}
	if expr == nil || len(rec.returns) >= 8 {
		rec.bad = true
		return
	}
	rec.returns = append(rec.returns, handlerFactoryReturn{expr: expr, env: env})
}

func (f *sourceFile) recordHandlerFactoryCandidate(fn *sitter.Node) uint64 {
	if fn == nil || !isFunction(fn) {
		return 0
	}
	id := f.fnID(fn)
	if f.factoryCandidateFns == nil {
		f.factoryCandidateFns = make(map[uint64]*sitter.Node)
	}
	if _, exists := f.factoryCandidateFns[id]; !exists {
		f.remaining -= 8
		f.factoryCandidateFns[id] = fn
	}
	return id
}

// handlerBodyFromValue resolves a single object-literal property value to a
// handler body. Unsupported or mutated values fail closed.
func (f *sourceFile) handlerBodyFromValue(val *sitter.Node, env *scope) *handlerBody {
	if val == nil || env == nil || f.remaining < 0 {
		return nil
	}
	v := unwrapExpr(val)
	if v == nil {
		return nil
	}
	if isFunction(v) {
		if f.mutated[v.Id()] || f.mutatedFns[v.Id()] {
			return nil
		}
		return f.body(v)
	}
	switch kind(v) {
	case "identifier", "shorthand_property_identifier":
		b, ok := env.lookup(f.text(v))
		if !ok || b.mutable {
			return nil
		}
		if b.handler != nil && !f.mutated[b.handler.Id()] && !f.mutatedFns[b.handler.Id()] {
			return f.body(b.handler)
		}
		if b.constant != nil {
			fn := unwrapExpr(b.constant)
			if isFunction(fn) && !f.mutated[fn.Id()] && !f.mutatedFns[fn.Id()] {
				return f.body(fn)
			}
		}
	}
	return nil
}

func (f *sourceFile) summarizeHandlerObjectLiteral(obj *sitter.Node, env *scope) map[string]*handlerBody {
	if obj == nil || env == nil || kind(obj) != "object" || f.mutated[obj.Id()] || f.remaining < 0 {
		return nil
	}
	props := make(map[string]*handlerBody)
	seen := make(map[string]bool)
	count := 0
	for item := range children(obj) {
		if f.remaining < 0 {
			return nil
		}
		count++
		if count > maxHandlerObjectProps {
			return nil
		}
		switch item.Kind() {
		case "spread_element":
			return nil
		case "method_definition":
			if hasToken(item, "get") || hasToken(item, "set") {
				return nil
			}
			key := f.propertyKeyText(item.ChildByFieldName("name"))
			if key == "" || seen[key] {
				return nil
			}
			seen[key] = true
			if !f.mutated[item.Id()] && !f.mutatedFns[item.Id()] {
				props[key] = f.body(item)
			}
		case "pair":
			key := f.propertyKeyText(item.ChildByFieldName("key"))
			if key == "" || seen[key] {
				return nil
			}
			seen[key] = true
			if body := f.handlerBodyFromValue(item.ChildByFieldName("value"), env); body != nil {
				props[key] = body
			}
		case "shorthand_property_identifier":
			key := f.text(item)
			if key == "" || seen[key] {
				return nil
			}
			seen[key] = true
			if body := f.handlerBodyFromValue(item, env); body != nil {
				props[key] = body
			}
		default:
			return nil
		}
	}
	if len(props) == 0 {
		return nil
	}
	f.remaining -= 16 + count*8
	if f.remaining < 0 {
		return nil
	}
	return props
}

func (f *sourceFile) unwrapFrozenConstObject(n *sitter.Node) *sitter.Node {
	obj := f.constantValue(n)
	for depth := 0; depth < maxConstDepth && obj != nil && !f.mutated[obj.Id()] && f.objectFreezeCalls[obj.Id()]; depth++ {
		arg := onlyArgument(obj.ChildByFieldName("arguments"))
		if arg == nil {
			return nil
		}
		obj = f.constantValue(arg)
	}
	if obj == nil || kind(obj) != "object" || f.mutated[obj.Id()] {
		return nil
	}
	return obj
}

func (f *sourceFile) summarizeHandlerFactoryNode(fn *sitter.Node) map[string]*handlerBody {
	if fn == nil || !isFunction(fn) || f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] || f.remaining < 0 {
		return nil
	}
	rec := f.handlerFactoryReturns[fn.Id()]
	if rec == nil || rec.bad || len(rec.returns) == 0 {
		return nil
	}
	var first map[string]*handlerBody
	var keys []string
	for _, ret := range rec.returns {
		if ret.expr == nil || f.remaining < 0 {
			return nil
		}
		obj := f.unwrapFrozenConstObject(ret.expr)
		if obj == nil {
			return nil
		}
		env := ret.env
		if env == nil {
			env = f.rootScope
		}
		props := f.summarizeHandlerObjectLiteral(obj, env)
		if len(props) == 0 {
			return nil
		}
		if first == nil {
			first = props
			keys = slices.Sorted(maps.Keys(props))
			continue
		}
		if len(props) != len(keys) {
			return nil
		}
		for _, key := range keys {
			if props[key] != first[key] {
				return nil
			}
		}
	}
	return first
}

func (f *sourceFile) materializeHandlerObjectExports() {
	if f.remaining < 0 {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		if name == "" || name == "default" {
			continue
		}
		cand := f.exportConstCandidates[name]
		if cand.node == nil {
			continue
		}
		obj := f.unwrapFrozenConstObject(cand.node)
		if obj == nil {
			continue
		}
		env := f.objectScopes[obj.Id()]
		if env == nil {
			env = f.rootScope
		}
		props := f.summarizeHandlerObjectLiteral(obj, env)
		if len(props) == 0 {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.handlerObjectExports == nil {
			f.handlerObjectExports = make(map[string]map[string]*handlerBody)
		}
		f.handlerObjectExports[name] = props
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportWrapperCandidates)) {
		if f.remaining < 0 {
			return
		}
		if name == "" || name == "default" {
			continue
		}
		cand := f.exportWrapperCandidates[name]
		if cand.fnNode == nil || !isFunction(cand.fnNode) {
			continue
		}
		props := f.summarizeHandlerFactoryNode(cand.fnNode)
		if len(props) == 0 {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.handlerFactoryExports == nil {
			f.handlerFactoryExports = make(map[string]map[string]*handlerBody)
		}
		f.handlerFactoryExports[name] = props
	}
	for _, id := range slices.Sorted(maps.Keys(f.factoryCandidateFns)) {
		if f.remaining < 0 {
			return
		}
		fn := f.factoryCandidateFns[id]
		props := f.summarizeHandlerFactoryNode(fn)
		if len(props) == 0 {
			continue
		}
		f.remaining -= 24
		if f.remaining < 0 {
			return
		}
		if f.handlerFactoryFns == nil {
			f.handlerFactoryFns = make(map[uint64]map[string]*handlerBody)
		}
		f.handlerFactoryFns[id] = props
	}
}

func (m *moduleSummary) handlerObjImportMutated(ref importRef) bool {
	if ref.file == "" {
		return false
	}
	return m.objMutatedImports[ref] || m.objMutatedImports[importRef{file: ref.file, name: "*"}]
}

func (m *moduleSummary) resolveHandlerObjectProp(index moduleIndex, ref handlerObjRef, prop string, depth int, seen []importRef) (*handlerBody, string) {
	if m == nil || m.remaining < 0 {
		return nil, "resource_limit"
	}
	m.remaining -= 16 + len(prop)
	if m.remaining < 0 {
		return nil, "resource_limit"
	}
	if prop == "" || ref.kind == handlerObjNone {
		return nil, "unresolved_handler"
	}
	if depth > maxReExports {
		return nil, "depth_exceeded"
	}
	if ref.initID != 0 && m.handlerObjMutated[ref.initID] {
		return nil, "mutated_handler_object"
	}
	switch ref.kind {
	case handlerObjConst:
		if m.handlerObjImportMutated(ref.ref) {
			return nil, "mutated_handler_object"
		}
		return m.resolveHandlerObjectExport(index, ref.ref, prop, false, depth, seen)
	case handlerObjFactory:
		if ref.ref.file == "" && ref.localFnID != 0 {
			props := m.handlerFactoryFns[ref.localFnID]
			if props == nil {
				return nil, "unresolved_handler_factory"
			}
			body := props[prop]
			if body == nil {
				return nil, "missing_handler_property"
			}
			return body, ""
		}
		if m.handlerObjImportMutated(ref.ref) {
			return nil, "mutated_handler_object"
		}
		return m.resolveHandlerObjectExport(index, ref.ref, prop, true, depth, seen)
	default:
		return nil, "unresolved_handler"
	}
}

func (m *moduleSummary) resolveHandlerObjectExport(index moduleIndex, ref importRef, prop string, factory bool, depth int, seen []importRef) (*handlerBody, string) {
	if depth > maxReExports {
		return nil, "depth_exceeded"
	}
	if ref.file == "" || ref.name == "" || ref.name == "*" {
		return nil, "unresolved_handler"
	}
	for _, seenRef := range seen {
		if seenRef == ref {
			return nil, "cycle"
		}
	}
	m.remaining -= 16 + len(ref.name)
	if m.remaining < 0 {
		return nil, "resource_limit"
	}
	mod := index[ref.file]
	if mod == nil {
		return nil, "unresolved_handler"
	}
	var table map[string]map[string]*handlerBody
	if factory {
		table = mod.handlerFactoryExports
	} else {
		table = mod.handlerObjectExports
	}
	if props, ok := table[ref.name]; ok {
		body := props[prop]
		if body == nil {
			return nil, "missing_handler_property"
		}
		return body, ""
	}
	if target, ok := mod.exports[ref.name]; ok {
		if target.imported.file != "" {
			if mod.handlerObjImportMutated(target.imported) {
				return nil, "mutated_handler_object"
			}
			nextSeen := append(append([]importRef(nil), seen...), ref)
			return m.resolveHandlerObjectExport(index, target.imported, prop, factory, depth+1, nextSeen)
		}
		return nil, "missing_handler_property"
	}
	if ref.name == "default" {
		return nil, "unresolved_handler"
	}
	var found *handlerBody
	nextSeen := append(append([]importRef(nil), seen...), ref)
	for _, star := range mod.stars {
		probeRef := importRef{file: star, name: ref.name}
		body, _ := m.resolveHandlerObjectExport(index, probeRef, prop, factory, depth+1, nextSeen)
		if m.remaining < 0 {
			return nil, "resource_limit"
		}
		if body == nil {
			continue
		}
		if found != nil && found != body {
			return nil, "ambiguous"
		}
		found = body
	}
	if found != nil {
		return found, ""
	}
	return nil, "unresolved_handler"
}
