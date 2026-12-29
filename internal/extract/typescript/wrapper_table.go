package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const maxWrapperTableOps = 64

// factoryTableReturn records a function's return value so object-returning
// registration factories can be summarized into bounded property tables after
// the main walk has built local wrapper specs.
type factoryTableReturn struct {
	fn        *sitter.Node
	node      *sitter.Node
	env       *scope
	sawReturn bool
	object    bool
	conflict  bool
}

type wrapperTableEntry struct {
	spec     *regWrapperSpec
	fnID     uint64
	file     string
	imported importRef
}

type wrapperTableOpKind uint8

const (
	wrapTableOpProp wrapperTableOpKind = iota
	wrapTableOpSpreadLocalFactory
	wrapTableOpSpreadImport
)

type wrapperTableOp struct {
	kind      wrapperTableOpKind
	prop      string
	entry     wrapperTableEntry
	localFnID uint64
	ref       importRef
}

type wrapperTable struct {
	ops []wrapperTableOp
}

type wrapperTableExport struct {
	fnID     uint64
	table    *wrapperTable
	imported importRef
}

type wrapperTableExportCandidate struct {
	fnID uint64
	node *sitter.Node
	ref  importRef
}

type wrapperPropertyReceiverKind uint8

const (
	propRecvNone wrapperPropertyReceiverKind = iota
	propRecvLocalFactory
	propRecvImport
	propRecvLocalObject
)

type wrapperPropertyCallNode struct {
	call        *sitter.Node
	owner       *sitter.Node
	prop        string
	kind        wrapperPropertyReceiverKind
	localFnID   uint64
	ref         importRef
	objectNode  *sitter.Node
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	argValues   []wrapperCallArgBinding
}

type wrapperPropertyCall struct {
	site        model.Location
	prop        string
	kind        wrapperPropertyReceiverKind
	localFnID   uint64
	ref         importRef
	localTable  *wrapperTable
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	args        []*wrapperCallArg
}

func (f *sourceFile) noteFactoryTableReturn(fn, value *sitter.Node, env *scope) {
	if fn == nil {
		return
	}
	if f.factoryTableReturns == nil {
		f.factoryTableReturns = make(map[uintptr]*factoryTableReturn)
	}
	info := f.factoryTableReturns[fn.Id()]
	if info == nil {
		info = &factoryTableReturn{fn: fn}
		f.factoryTableReturns[fn.Id()] = info
	}
	if info.sawReturn {
		info.conflict = true
		return
	}
	info.sawReturn = true
	v := unwrapExpr(value)
	if kind(v) != "object" {
		return
	}
	info.node = v
	info.env = env
	info.object = true
}

func (f *sourceFile) recordObjectScope(obj *sitter.Node, env *scope) {
	if obj == nil || kind(obj) != "object" || env == nil {
		return
	}
	if f.objectScopes == nil {
		f.objectScopes = make(map[uintptr]*scope)
	}
	if len(f.objectScopes) >= 4096 {
		return
	}
	f.objectScopes[obj.Id()] = env
}

func (f *sourceFile) localWrapperForNode(fn *sitter.Node) *localRegWrapper {
	if fn == nil {
		return nil
	}
	if f.mutatedFns[fn.Id()] || f.mutated[fn.Id()] {
		return nil
	}
	if lw := f.localWrappers[fn.Id()]; lw != nil {
		return lw
	}
	return f.synthesizeTableWrapper(fn)
}

// A factory table method may delegate once to another local bound wrapper
// method (for example accountTool -> registerTool). Reuse the direct wrapper
// builder over that single call site so argument/description/schema forwarding
// stays identical, and suppress the inner call as a standalone registration.
func (f *sourceFile) synthesizeTableWrapper(fn *sitter.Node) *localRegWrapper {
	if fn == nil || f.remaining < 0 || f.mutatedFns[fn.Id()] || f.mutated[fn.Id()] {
		return nil
	}
	switch fn.Kind() {
	case "function_declaration", "function_expression", "arrow_function", "method_definition":
	default:
		return nil
	}
	if kind(fn.Parent()) == "class_body" {
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	var call *localWrapperCall
	for i := range f.localWrapperCalls {
		lwc := &f.localWrapperCalls[i]
		if lwc.owner == nil || lwc.owner.Id() != fn.Id() || lwc.call == nil {
			continue
		}
		if lwc.call.StartByte() < body.StartByte() || lwc.call.EndByte() > body.EndByte() {
			continue
		}
		if call != nil {
			return nil
		}
		call = lwc
	}
	if call == nil || call.targetFn == nil || call.targetFn.Id() == fn.Id() || call.hasSpread || call.tooManyArgs || call.inLoop {
		return nil
	}
	inner := f.localWrappers[call.targetFn.Id()]
	if inner == nil || inner.spec == nil || inner.spec.receiverSrc.kind != wrapSrcNone {
		return nil
	}
	fake := registration{
		call:         call.call,
		owner:        fn,
		method:       inner.spec.method,
		deferred:     !inner.spec.receiverConcrete,
		origin:       inner.spec.receiverOrigin,
		fallbackGap:  inner.spec.receiverFallback,
		expectedRole: server,
	}
	f.remaining -= 64
	if f.remaining < 0 {
		return nil
	}
	lw := f.buildRegWrapper(fn, fake, -1)
	if lw == nil {
		return nil
	}
	if f.localWrappers == nil {
		f.localWrappers = make(map[uintptr]*localRegWrapper)
	}
	f.localWrappers[fn.Id()] = lw
	if f.suppressedWrapperCalls == nil {
		f.suppressedWrapperCalls = make(map[uintptr]bool)
	}
	f.suppressedWrapperCalls[call.call.Id()] = true
	if f.calledLocalWrappers == nil {
		f.calledLocalWrappers = make(map[uint64]bool)
	}
	f.calledLocalWrappers[inner.fnID] = true
	return lw
}

func (f *sourceFile) buildWrapperTables() {
	if len(f.factoryTableReturns) > 0 {
		type factoryReturnEntry struct {
			info *factoryTableReturn
			fnID uint64
		}
		entries := make([]factoryReturnEntry, 0, len(f.factoryTableReturns))
		for _, info := range f.factoryTableReturns {
			if info == nil || info.fn == nil || info.conflict || !info.object || info.node == nil || info.env == nil {
				continue
			}
			entries = append(entries, factoryReturnEntry{info: info, fnID: f.fnID(info.fn)})
		}
		slices.SortFunc(entries, func(a, b factoryReturnEntry) int {
			if a.info.fn.StartByte() != b.info.fn.StartByte() {
				if a.info.fn.StartByte() < b.info.fn.StartByte() {
					return -1
				}
				return 1
			}
			if a.fnID < b.fnID {
				return -1
			}
			if a.fnID > b.fnID {
				return 1
			}
			return 0
		})
		for _, entry := range entries {
			if f.remaining < 0 {
				return
			}
			table, ok := f.buildTableOps(entry.info.node, entry.info.env, nil, 0)
			if !ok || len(table.ops) == 0 || entry.fnID == 0 {
				continue
			}
			if f.wrapperTables == nil {
				f.wrapperTables = make(map[uint64]*wrapperTable)
			}
			f.wrapperTables[entry.fnID] = table
		}
	}
	f.buildWrapperTableExports()
}

func (f *sourceFile) buildTableOps(obj *sitter.Node, env *scope, trail []uintptr, depth int) (*wrapperTable, bool) {
	if obj == nil || env == nil || depth > maxPropDepth || f.remaining < 0 {
		return nil, false
	}
	obj = unwrapExpr(obj)
	if kind(obj) != "object" || slices.Contains(trail, obj.Id()) {
		return nil, false
	}
	trail = append(trail, obj.Id())
	table := &wrapperTable{}
	ok := f.appendObjectTableOps(table, obj, env, trail, depth+1)
	if !ok || len(table.ops) > maxWrapperTableOps {
		return nil, false
	}
	return table, true
}

func (f *sourceFile) appendObjectTableOps(table *wrapperTable, obj *sitter.Node, env *scope, trail []uintptr, depth int) bool {
	if obj == nil || env == nil || depth > maxPropDepth || f.remaining < 0 || len(table.ops) >= maxWrapperTableOps {
		return false
	}
	for item := range children(obj) {
		if f.remaining < 0 || len(table.ops) >= maxWrapperTableOps {
			return false
		}
		f.remaining -= 8
		switch item.Kind() {
		case "spread_element":
			arg := first(item)
			if !f.appendSpreadOps(table, arg, env, trail, depth+1) {
				return false
			}
		case "method_definition":
			if hasToken(item, "get") || hasToken(item, "set") {
				continue
			}
			name := f.propertyKeyText(item.ChildByFieldName("name"))
			if name == "" {
				return false
			}
			entry, ok := f.tableEntryForValue(item, env)
			if !ok {
				continue
			}
			table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpProp, prop: name, entry: entry})
		case "pair":
			name := f.propertyKeyText(item.ChildByFieldName("key"))
			if name == "" {
				return false
			}
			entry, ok := f.tableEntryForValue(item.ChildByFieldName("value"), env)
			if !ok {
				continue
			}
			table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpProp, prop: name, entry: entry})
		case "shorthand_property_identifier":
			name := f.text(item)
			if name == "" {
				return false
			}
			entry, ok := f.tableEntryForValue(item, env)
			if !ok {
				continue
			}
			table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpProp, prop: name, entry: entry})
		default:
			// Computed keys or other dynamic object members cannot be safely
			// summarized as a registration table.
			return false
		}
	}
	return true
}

func (f *sourceFile) propertyKeyText(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	switch n.Kind() {
	case "property_identifier", "shorthand_property_identifier":
		return f.text(n)
	case "string":
		if s := f.literal(n); s != nil {
			return *s
		}
	}
	return ""
}

func (f *sourceFile) appendSpreadOps(table *wrapperTable, value *sitter.Node, env *scope, trail []uintptr, depth int) bool {
	if f.remaining < 0 || depth > maxPropDepth || len(table.ops) >= maxWrapperTableOps {
		return false
	}
	ops, ok := f.buildSpreadOps(value, env, trail, depth)
	if !ok {
		return false
	}
	if len(table.ops)+len(ops) > maxWrapperTableOps {
		return false
	}
	table.ops = append(table.ops, ops...)
	return true
}

func (f *sourceFile) buildSpreadOps(value *sitter.Node, env *scope, trail []uintptr, depth int) ([]wrapperTableOp, bool) {
	if value == nil || env == nil || depth > maxPropDepth || f.remaining < 0 {
		return nil, false
	}
	f.remaining -= 8
	v := unwrapExpr(value)
	switch kind(v) {
	case "object":
		if slices.Contains(trail, v.Id()) {
			return nil, false
		}
		nextTrail := append(append([]uintptr(nil), trail...), v.Id())
		table := &wrapperTable{}
		if !f.appendObjectTableOps(table, v, env, nextTrail, depth+1) {
			return nil, false
		}
		return table.ops, true
	case "identifier", "shorthand_property_identifier":
		b, ok := env.lookup(f.text(v))
		if !ok || b.mutable {
			return nil, false
		}
		if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" && b.handler == nil && b.constant == nil {
			return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: b.ref}}, true
		}
		if b.constant != nil {
			return f.buildSpreadOps(b.constant, env, trail, depth+1)
		}
		return nil, false
	case "member_expression":
		rb := f.reference(v, env)
		if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" {
			return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: rb.ref}}, true
		}
		return nil, false
	case "call_expression":
		callee := unwrapExpr(v.ChildByFieldName("function"))
		switch kind(callee) {
		case "identifier":
			b, ok := env.lookup(f.text(callee))
			if !ok || b.mutable {
				return nil, false
			}
			if b.handler != nil && !f.mutatedFns[b.handler.Id()] {
				if fnID := f.fnID(b.handler); fnID != 0 {
					return []wrapperTableOp{{kind: wrapTableOpSpreadLocalFactory, localFnID: fnID}}, true
				}
			}
			if b.constant != nil {
				if fn := unwrapExpr(b.constant); isFunction(fn) && !f.mutatedFns[fn.Id()] {
					if fnID := f.fnID(fn); fnID != 0 {
						return []wrapperTableOp{{kind: wrapTableOpSpreadLocalFactory, localFnID: fnID}}, true
					}
				}
			}
			if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
				return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: b.ref}}, true
			}
		case "member_expression":
			rb := f.reference(callee, env)
			if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" {
				return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: rb.ref}}, true
			}
		}
	}
	return nil, false
}

func (f *sourceFile) tableEntryForValue(value *sitter.Node, env *scope) (wrapperTableEntry, bool) {
	if value == nil || env == nil {
		return wrapperTableEntry{}, false
	}
	v := unwrapExpr(value)
	if isFunction(v) {
		if lw := f.localWrapperForNode(v); lw != nil && lw.spec != nil {
			return wrapperTableEntry{spec: lw.spec, fnID: lw.fnID, file: f.path}, true
		}
		return wrapperTableEntry{}, false
	}
	switch kind(v) {
	case "identifier", "shorthand_property_identifier":
		b, ok := env.lookup(f.text(v))
		if !ok || b.mutable {
			return wrapperTableEntry{}, false
		}
		if b.handler != nil {
			if lw := f.localWrapperForNode(b.handler); lw != nil && lw.spec != nil {
				return wrapperTableEntry{spec: lw.spec, fnID: lw.fnID, file: f.path}, true
			}
		}
		if b.constant != nil {
			if fn := unwrapExpr(b.constant); isFunction(fn) {
				if lw := f.localWrapperForNode(fn); lw != nil && lw.spec != nil {
					return wrapperTableEntry{spec: lw.spec, fnID: lw.fnID, file: f.path}, true
				}
			}
		}
		if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
			return wrapperTableEntry{imported: b.ref}, true
		}
	case "member_expression":
		rb := f.reference(v, env)
		if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" {
			return wrapperTableEntry{imported: rb.ref}, true
		}
	}
	return wrapperTableEntry{}, false
}

func (f *sourceFile) buildWrapperTableExports() {
	if len(f.tableExportCandidates) == 0 {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.tableExportCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.tableExportCandidates[name]
		var exp wrapperTableExport
		switch {
		case cand.fnID != 0:
			exp.fnID = cand.fnID
		case cand.ref.file != "" && cand.ref.name != "":
			exp.imported = cand.ref
		case cand.node != nil:
			node := unwrapExpr(cand.node)
			switch kind(node) {
			case "object":
				env := f.objectScopes[node.Id()]
				if env == nil {
					env = f.rootScope
				}
				if table, ok := f.buildTableOps(node, env, nil, 0); ok && len(table.ops) > 0 {
					exp.table = table
				}
			case "call_expression":
				if ops, ok := f.buildSpreadOps(node, f.rootScope, nil, 0); ok && len(ops) > 0 {
					exp.table = &wrapperTable{ops: ops}
				}
			case "identifier", "shorthand_property_identifier":
				if f.rootScope != nil {
					if b, ok := f.rootScope.lookup(f.text(node)); ok && !b.mutable {
						switch {
						case b.handler != nil:
							exp.fnID = f.fnID(b.handler)
						case b.ref.file != "" && b.ref.name != "" && b.ref.name != "*":
							exp.imported = b.ref
						case b.constant != nil:
							if inner := unwrapExpr(b.constant); isFunction(inner) {
								exp.fnID = f.fnID(inner)
							} else if kind(inner) == "object" {
								env := f.objectScopes[inner.Id()]
								if env == nil {
									env = f.rootScope
								}
								if table, ok := f.buildTableOps(inner, env, nil, 0); ok && len(table.ops) > 0 {
									exp.table = table
								}
							}
						}
					}
				}
			}
		}
		if exp.fnID == 0 && exp.table == nil && exp.imported.file == "" {
			continue
		}
		if f.wrapperTableExports == nil {
			f.wrapperTableExports = make(map[string]wrapperTableExport)
		}
		f.wrapperTableExports[name] = exp
	}
}

func tableEntryResolved(index moduleIndex, entry wrapperTableEntry, budget *int) (wrapperTableEntry, bool) {
	if entry.spec != nil {
		return entry, true
	}
	if entry.imported.file != "" && entry.imported.name != "" && entry.imported.name != "*" {
		tmod, exp := resolveWrapperExport(index, entry.imported, nil, budget)
		if tmod != nil && exp.spec != nil {
			entry.spec = exp.spec
			entry.fnID = exp.fnID
			entry.file = tmod.path
			entry.imported = importRef{}
			return entry, true
		}
	}
	return entry, false
}

func resolveWrapperTableExport(index moduleIndex, ref importRef, stack []importRef, budget *int) (*moduleSummary, *wrapperTable, bool) {
	*budget -= 16
	if *budget < 0 {
		return nil, nil, false
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= maxPropDepth+1 || slices.Contains(stack, ref) {
		return nil, nil, false
	}
	next := append(append([]importRef(nil), stack...), ref)
	if exp, ok := mod.wrapperTableExports[ref.name]; ok {
		switch {
		case exp.table != nil:
			return mod, exp.table, true
		case exp.fnID != 0:
			if table := mod.wrapperTables[exp.fnID]; table != nil {
				return mod, table, true
			}
			return nil, nil, false
		case exp.imported.file != "":
			return resolveWrapperTableExport(index, exp.imported, next, budget)
		}
		return nil, nil, false
	}
	if ref.name == "default" || ref.name == "" {
		return nil, nil, false
	}
	var foundMod *moduleSummary
	var foundTable *wrapperTable
	for _, star := range mod.stars {
		sm, st, ok := resolveWrapperTableExport(index, importRef{file: star, name: ref.name}, next, budget)
		if *budget < 0 {
			return nil, nil, false
		}
		if ok {
			if foundMod != nil {
				return nil, nil, false
			}
			foundMod, foundTable = sm, st
		}
	}
	return foundMod, foundTable, foundMod != nil
}

func evalWrapperTable(index moduleIndex, mod *moduleSummary, table *wrapperTable, stack []*wrapperTable, depth int, budget *int) (map[string]wrapperTableEntry, bool) {
	if mod == nil || table == nil || depth > maxPropDepth || *budget < 0 || slices.Contains(stack, table) {
		return nil, false
	}
	*budget -= 16
	if *budget < 0 {
		return nil, false
	}
	if len(table.ops) > maxWrapperTableOps {
		return nil, false
	}
	next := append(append([]*wrapperTable(nil), stack...), table)
	entries := make(map[string]wrapperTableEntry)
	for _, op := range table.ops {
		if *budget < 0 {
			return nil, false
		}
		switch op.kind {
		case wrapTableOpProp:
			entry, ok := tableEntryResolved(index, op.entry, budget)
			if !ok {
				continue
			}
			entries[op.prop] = entry
		case wrapTableOpSpreadLocalFactory:
			target := mod.wrapperTables[op.localFnID]
			if target == nil {
				return nil, false
			}
			sub, ok := evalWrapperTable(index, mod, target, next, depth+1, budget)
			if !ok {
				return nil, false
			}
			for _, key := range slices.Sorted(maps.Keys(sub)) {
				entries[key] = sub[key]
			}
		case wrapTableOpSpreadImport:
			tmod, target, ok := resolveWrapperTableExport(index, op.ref, nil, budget)
			if !ok {
				return nil, false
			}
			sub, ok := evalWrapperTable(index, tmod, target, next, depth+1, budget)
			if !ok {
				return nil, false
			}
			for _, key := range slices.Sorted(maps.Keys(sub)) {
				entries[key] = sub[key]
			}
		}
	}
	return entries, true
}

func (f *sourceFile) observeWrapperPropertyCall(call *sitter.Node, env *scope, owner *sitter.Node) {
	if call == nil || env == nil || f.remaining < 0 {
		return
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	var prop string
	var recvKind wrapperPropertyReceiverKind
	var localFnID uint64
	var ref importRef
	var objectNode *sitter.Node
	switch kind(callee) {
	case "member_expression":
		prop = f.text(callee.ChildByFieldName("property"))
		if prop == "" {
			return
		}
		obj := unwrapExpr(callee.ChildByFieldName("object"))
		if obj == nil {
			return
		}
		recvKind, localFnID, ref, objectNode = f.classifyPropertyReceiver(obj, env)
	case "identifier":
		b, ok := env.lookup(f.text(callee))
		if !ok || b.mutable || b.tableOrigin.kind != originFactoryCall || b.tableProp == "" || b.tableProp == "*" {
			return
		}
		prop = b.tableProp
		if b.tableOrigin.localFnID != 0 {
			recvKind, localFnID = propRecvLocalFactory, b.tableOrigin.localFnID
		} else if b.tableOrigin.ref.file != "" && b.tableOrigin.ref.name != "" && b.tableOrigin.ref.name != "*" {
			recvKind, ref = propRecvImport, b.tableOrigin.ref
		}
	default:
		return
	}
	if recvKind == propRecvNone {
		return
	}
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	f.remaining -= 16
	if f.remaining < 0 {
		return
	}
	node := wrapperPropertyCallNode{
		call:       call,
		owner:      owner,
		prop:       prop,
		kind:       recvKind,
		localFnID:  localFnID,
		ref:        ref,
		objectNode: objectNode,
		inLoop:     f.inRegistrationLoop(call),
	}
	count := 0
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			node.hasSpread = true
			break
		}
		count++
		if count > maxWrapperCallArgs {
			node.tooManyArgs = true
			break
		}
		f.remaining -= 8
		if f.remaining < 0 {
			return
		}
		vb := f.value(arg, env)
		node.argValues = append(node.argValues, wrapperCallArgBinding{
			role:           vb.role,
			instance:       vb.instance,
			origin:         vb.origin,
			objOriginProps: vb.objOriginProps,
		})
	}
	f.wrapperPropertyCallNodes = append(f.wrapperPropertyCallNodes, node)
}

func (f *sourceFile) classifyPropertyReceiver(obj *sitter.Node, env *scope) (wrapperPropertyReceiverKind, uint64, importRef, *sitter.Node) {
	rb := f.value(obj, env)
	if rb.origin.kind == originFactoryCall {
		if rb.origin.localFnID != 0 {
			return propRecvLocalFactory, rb.origin.localFnID, importRef{}, nil
		}
		if rb.origin.ref.file != "" && rb.origin.ref.name != "" && rb.origin.ref.name != "*" {
			return propRecvImport, 0, rb.origin.ref, nil
		}
	}
	if kind(obj) == "identifier" {
		if b, ok := env.lookup(f.text(obj)); ok && !b.mutable {
			if b.origin.kind == originFactoryCall {
				if b.origin.localFnID != 0 {
					return propRecvLocalFactory, b.origin.localFnID, importRef{}, nil
				}
				if b.origin.ref.file != "" && b.origin.ref.name != "" && b.origin.ref.name != "*" {
					return propRecvImport, 0, b.origin.ref, nil
				}
			}
			if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
				return propRecvImport, 0, b.ref, nil
			}
			if b.constant != nil {
				if objNode := unwrapExpr(b.constant); kind(objNode) == "object" {
					return propRecvLocalObject, 0, importRef{}, objNode
				}
			}
		}
	}
	if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" {
		return propRecvImport, 0, rb.ref, nil
	}
	if rb.constant != nil {
		if objNode := unwrapExpr(rb.constant); kind(objNode) == "object" {
			return propRecvLocalObject, 0, importRef{}, objNode
		}
	}
	return propRecvNone, 0, importRef{}, nil
}

func (f *sourceFile) materializeWrapperPropertyCalls() {
	if len(f.wrapperPropertyCallNodes) == 0 {
		return
	}
	for _, pc := range f.wrapperPropertyCallNodes {
		if f.remaining < 0 {
			return
		}
		f.remaining -= 16
		entry := wrapperPropertyCall{
			site:        *f.location(pc.call),
			prop:        pc.prop,
			kind:        pc.kind,
			localFnID:   pc.localFnID,
			ref:         pc.ref,
			inLoop:      pc.inLoop,
			hasSpread:   pc.hasSpread,
			tooManyArgs: pc.tooManyArgs,
		}
		if pc.kind == propRecvLocalObject && pc.objectNode != nil {
			if tbl := f.objectTable(pc.objectNode); tbl != nil {
				entry.localTable = tbl
				if f.suppressedRegCalls == nil {
					f.suppressedRegCalls = make(map[uintptr]bool)
				}
				f.suppressedRegCalls[pc.call.Id()] = true
			}
		}
		if pc.kind == propRecvLocalFactory {
			if f.wrapperTables != nil && f.wrapperTables[pc.localFnID] != nil {
				if f.suppressedRegCalls == nil {
					f.suppressedRegCalls = make(map[uintptr]bool)
				}
				f.suppressedRegCalls[pc.call.Id()] = true
			}
		}
		if !pc.inLoop {
			idx := 0
			for arg := range children(pc.call.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" || idx >= len(pc.argValues) || f.remaining < 0 {
					break
				}
				entry.args = append(entry.args, f.summarizeWrapperCallArg(arg, pc.argValues[idx], 2))
				idx++
			}
		}
		f.wrapperPropertyCalls = append(f.wrapperPropertyCalls, entry)
	}
}

func (f *sourceFile) objectTable(obj *sitter.Node) *wrapperTable {
	if obj == nil {
		return nil
	}
	if f.objectTables == nil {
		f.objectTables = make(map[uintptr]*wrapperTable)
	}
	if table, ok := f.objectTables[obj.Id()]; ok {
		return table
	}
	env := f.objectScopes[obj.Id()]
	if env == nil {
		env = f.rootScope
	}
	table, ok := f.buildTableOps(obj, env, nil, 0)
	if !ok || len(table.ops) == 0 {
		f.objectTables[obj.Id()] = nil
		return nil
	}
	f.objectTables[obj.Id()] = table
	return table
}

func sameCallSite(a, b model.Location) bool {
	return a.Path == b.Path && a.StartLine == b.StartLine && a.StartColumn == b.StartColumn
}

func (m *moduleSummary) removeDeferredAtSite(site model.Location) {
	if len(m.deferredRegs) == 0 {
		return
	}
	filtered := m.deferredRegs[:0]
	for _, def := range m.deferredRegs {
		if sameCallSite(def.site, site) {
			continue
		}
		filtered = append(filtered, def)
	}
	m.deferredRegs = filtered
}

func processWrapperPropertyCalls(files []string, index moduleIndex, called map[wrapperKey]bool, hasSDK bool) {
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		addedGap := false
		for _, pc := range mod.wrapperPropertyCalls {
			if mod.remaining < 0 {
				break
			}
			mod.remaining -= 16
			var tableMod *moduleSummary
			var table *wrapperTable
			switch pc.kind {
			case propRecvLocalFactory:
				tableMod = mod
				if mod.wrapperTables != nil {
					table = mod.wrapperTables[pc.localFnID]
				}
			case propRecvLocalObject:
				tableMod = mod
				table = pc.localTable
			case propRecvImport:
				if tmod, tbl, ok := resolveWrapperTableExport(index, pc.ref, nil, &mod.remaining); ok {
					tableMod, table = tmod, tbl
				}
			}
			if table == nil || tableMod == nil {
				continue
			}
			entries, ok := evalWrapperTable(index, tableMod, table, nil, 0, &mod.remaining)
			if !ok || len(entries) == 0 {
				continue
			}
			entry, ok := entries[pc.prop]
			if !ok || entry.spec == nil {
				continue
			}
			// Suppress the direct registration interpretation recorded on
			// this call site; this property resolves to a bound table method.
			mod.removeDeferredAtSite(pc.site)
			for _, name := range slices.Sorted(maps.Keys(entries)) {
				e := entries[name]
				if e.fnID == 0 || e.file == "" {
					continue
				}
				called[wrapperKey{file: e.file, fnID: e.fnID}] = true
				if e.file == mod.path && mod.calledLocalWrappers != nil {
					mod.calledLocalWrappers[e.fnID] = true
				}
			}
			spec := entry.spec
			iwc := importedWrapperCall{
				site:        pc.site,
				inLoop:      pc.inLoop,
				hasSpread:   pc.hasSpread,
				tooManyArgs: pc.tooManyArgs,
				args:        pc.args,
			}
			concrete := spec.receiverConcrete
			var origin serverOrigin
			originFile := spec.receiverOriginFile
			if originFile == "" {
				originFile = entry.file
			}
			fallbackGap := spec.receiverFallback
			if !hasSDK && fallbackGap == "unresolved_server_receiver" {
				fallbackGap = ""
			}
			if spec.receiverSrc.kind != wrapSrcNone {
				concrete = false
				originFile = ""
				arg, _ := resolveImportedWrapperArg(pc.args, spec.receiverSrc)
				if arg != nil {
					if arg.role == server {
						concrete = true
					} else if arg.origin.kind != originNone {
						origin = arg.origin
					}
				}
				if !concrete && origin.kind == originNone {
					if hasSDK {
						mod.remaining -= 64 + len(mod.path)
						mod.result.UnresolvedRegistrations = append(mod.result.UnresolvedRegistrations, model.UnresolvedRegistration{
							Path: pc.site.Path, Line: pc.site.StartLine, Reason: "unresolved_server_receiver",
						})
						addedGap = true
					}
					continue
				}
			} else if !concrete {
				origin = spec.receiverOrigin
			}
			if concrete {
				mod.materializeImportedWrapperCall(iwc, spec)
				mod.materializedTools = true
				addedGap = true
			} else {
				st := mod.stageImportedWrapperCall(iwc, spec)
				mod.remaining -= 64
				if mod.remaining < 0 {
					break
				}
				mod.deferredRegs = append(mod.deferredRegs, deferredRegistration{
					regOrder:     len(mod.deferredRegs),
					origin:       origin,
					originFile:   originFile,
					expectedRole: server,
					fallbackGap:  fallbackGap,
					site:         pc.site,
					staged:       st,
				})
			}
		}
		if addedGap {
			slices.SortStableFunc(mod.result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
				if a.Line != b.Line {
					return a.Line - b.Line
				}
				if a.Reason < b.Reason {
					return -1
				}
				if a.Reason > b.Reason {
					return 1
				}
				return 0
			})
		}
	}
}

// recordTableExportCandidate captures non-mutable module exports that may
// represent a factory function, table object, or re-exported table reference.
func (f *sourceFile) recordTableExportCandidate(name string, node *sitter.Node, b binding) {
	if name == "" || b.mutable {
		return
	}
	var cand wrapperTableExportCandidate
	switch {
	case b.handler != nil:
		cand.fnID = f.fnID(b.handler)
	case b.constant != nil && isFunction(unwrapExpr(b.constant)):
		cand.fnID = f.fnID(unwrapExpr(b.constant))
	case node != nil && isFunction(unwrapExpr(node)):
		cand.fnID = f.fnID(unwrapExpr(node))
	case b.ref.file != "" && b.ref.name != "" && b.ref.name != "*":
		cand.ref = b.ref
	case node != nil && unwrapExpr(node) != nil:
		cand.node = unwrapExpr(node)
	case b.ref.file != "":
		cand.ref = b.ref
	}
	if cand.fnID == 0 && cand.ref.file == "" && cand.node == nil {
		return
	}
	if f.tableExportCandidates == nil {
		f.tableExportCandidates = make(map[string]wrapperTableExportCandidate)
	}
	f.tableExportCandidates[name] = cand
}
