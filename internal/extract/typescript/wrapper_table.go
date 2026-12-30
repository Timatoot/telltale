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
	wrapTableOpDelete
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
	ops               []wrapperTableOp
	delegateInnerFnID uint64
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
	recvNode    *sitter.Node
	instance    serverInstanceKey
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
// method (for example accountTool -> registerTool). Compose fn's parameters
// through inner.spec so remapped arguments, static metadata, and handlerPos are
// preserved faithfully, and suppress the inner call as a standalone registration.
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
	for i := range f.registrations {
		if reg := &f.registrations[i]; reg.owner != nil && reg.owner.Id() == fn.Id() {
			return nil
		}
	}
	for i := range f.wrapperPropertyCallNodes {
		if pc := &f.wrapperPropertyCallNodes[i]; pc.owner != nil && pc.owner.Id() == fn.Id() {
			return nil
		}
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
	if f.mutatedFns[call.targetFn.Id()] || f.mutated[call.targetFn.Id()] {
		return nil
	}
	inner := f.localWrappers[call.targetFn.Id()]
	if inner == nil || inner.spec == nil {
		return nil
	}
	argsNode := call.call.ChildByFieldName("arguments")
	if kind(argsNode) != "arguments" {
		return nil
	}
	var callArgs []*sitter.Node
	for arg := range children(argsNode) {
		if kind(arg) == "spread_element" {
			return nil
		}
		callArgs = append(callArgs, arg)
	}
	f.remaining -= 64
	if f.remaining < 0 {
		return nil
	}

	paramMap := make(map[string]wrapperArgSource)
	restConfigMap := make(map[string]restConfigBinding)
	if single := fn.ChildByFieldName("parameter"); single != nil {
		f.extractWrapperParamPattern(single, 0, paramMap, restConfigMap)
	} else if params := fn.ChildByFieldName("parameters"); params != nil {
		pos := 0
		for param := range children(params) {
			if pos >= maxWrapperCallArgs {
				break
			}
			f.extractWrapperParamPattern(param, pos, paramMap, restConfigMap)
			pos++
		}
	}
	if len(paramMap) == 0 {
		return nil
	}
	paramNames := make(map[string]bool, len(paramMap)+len(restConfigMap))
	for k := range paramMap {
		paramNames[k] = true
	}
	for k := range restConfigMap {
		paramNames[k] = true
	}
	badNames := f.collectMutatedAndShadowedInBody(body, paramNames, call.call)
	if f.remaining < 0 {
		return nil
	}
	for name := range badNames {
		delete(paramMap, name)
		delete(restConfigMap, name)
	}

	localConsts := make(map[string]*sitter.Node)
	if kind(body) == "statement_block" {
		stmts := 0
		for stmt := range children(body) {
			stmts++
			if stmts > maxWrapperBodyStmts {
				return nil
			}
			if stmt.EndByte() > call.call.StartByte() {
				break
			}
			if stmt.Kind() != "lexical_declaration" || kind(stmt.ChildByFieldName("kind")) != "const" {
				continue
			}
			for decl := range children(stmt) {
				if decl.Kind() != "variable_declarator" {
					continue
				}
				nameNode := decl.ChildByFieldName("name")
				rawVal := decl.ChildByFieldName("value")
				valNode := unwrapExpr(rawVal)
				if nameNode == nil || valNode == nil {
					continue
				}
				if f.mutated[rawVal.Id()] || f.mutated[valNode.Id()] {
					continue
				}
				switch nameNode.Kind() {
				case "identifier":
					id := f.text(nameNode)
					if badNames[id] || paramNames[id] {
						continue
					}
					localConsts[id] = valNode
				case "object_pattern":
					if kind(valNode) == "identifier" {
						if src, ok := paramMap[f.text(valNode)]; ok && src.kind == wrapSrcParam {
							sub := make(map[string]wrapperArgSource)
							subRest := make(map[string]restConfigBinding)
							f.extractWrapperParamPattern(nameNode, src.paramIdx, sub, subRest)
							for k, v := range sub {
								if !badNames[k] && !paramNames[k] {
									paramMap[k] = v
								}
							}
							for k, v := range subRest {
								if !badNames[k] && !paramNames[k] {
									restConfigMap[k] = v
								}
							}
						}
					}
				}
			}
		}
	}

	resolveLocal := func(n *sitter.Node) *sitter.Node {
		n = unwrapExpr(n)
		for depth := 0; depth < maxConstDepth && kind(n) == "identifier"; depth++ {
			next, ok := localConsts[f.text(n)]
			if !ok {
				break
			}
			n = unwrapExpr(next)
		}
		return n
	}

	resolveParam := func(n *sitter.Node) (wrapperArgSource, bool) {
		n = resolveLocal(n)
		if n == nil {
			return wrapperArgSource{}, false
		}
		switch n.Kind() {
		case "identifier", "shorthand_property_identifier":
			if src, ok := paramMap[f.text(n)]; ok {
				return src, true
			}
		case "member_expression":
			obj := resolveLocal(n.ChildByFieldName("object"))
			if kind(obj) == "identifier" {
				if src, ok := paramMap[f.text(obj)]; ok && src.kind == wrapSrcParam {
					prop := f.text(n.ChildByFieldName("property"))
					if prop != "" {
						return wrapperArgSource{kind: wrapSrcParamField, paramIdx: src.paramIdx, field: prop}, true
					}
				}
			}
		}
		return wrapperArgSource{}, false
	}

	unwrapDefaultParam := func(n *sitter.Node) (src wrapperArgSource, ok bool, defEmptyObj bool, defStr *string) {
		n = resolveLocal(n)
		if s, sok := resolveParam(n); sok {
			return s, true, false, nil
		}
		if kind(n) == "binary_expression" {
			op := f.text(n.ChildByFieldName("operator"))
			if op == "??" || op == "||" {
				if s, sok := resolveParam(n.ChildByFieldName("left")); sok {
					right := resolveLocal(n.ChildByFieldName("right"))
					if kind(right) == "object" {
						obj := f.object(right)
						if obj.complete && len(obj.values) == 0 {
							return s, true, true, nil
						}
					}
					if op == "??" {
						if lit := f.constString(right); lit != nil {
							return s, true, false, lit
						}
					}
				}
			}
		}
		return wrapperArgSource{}, false, false, nil
	}

	resolveInnerField := func(src wrapperArgSource) (node *sitter.Node, composed wrapperArgSource, hasComposed, missing, opaque bool) {
		if src.kind == wrapSrcNone || src.paramIdx < 0 || src.paramIdx >= len(callArgs) {
			return nil, wrapperArgSource{}, false, true, false
		}
		arg := resolveLocal(callArgs[src.paramIdx])
		if arg == nil || kind(arg) == "undefined" {
			return nil, wrapperArgSource{}, false, true, false
		}
		if src.kind == wrapSrcParam {
			return arg, wrapperArgSource{}, false, false, false
		}
		if fnSrc, ok := resolveParam(arg); ok {
			if fnSrc.kind == wrapSrcParam {
				return nil, wrapperArgSource{kind: wrapSrcParamField, paramIdx: fnSrc.paramIdx, field: src.field}, true, false, false
			}
			return nil, wrapperArgSource{}, false, false, true
		}
		objNode := arg
		if kind(objNode) != "object" {
			objNode = f.unwrapConstObj(f.constantValue(arg))
		}
		if kind(objNode) == "object" && !f.mutated[objNode.Id()] {
			obj := f.object(objNode)
			if val := obj.values[src.field]; val != nil {
				val = resolveLocal(val)
				if val == nil || kind(val) == "undefined" {
					return nil, wrapperArgSource{}, false, true, false
				}
				return val, wrapperArgSource{}, false, false, false
			}
			if !obj.complete {
				return nil, wrapperArgSource{}, false, false, true
			}
			return nil, wrapperArgSource{}, false, true, false
		}
		return nil, wrapperArgSource{}, false, false, true
	}

	fnID := f.fnID(fn)
	innerSpec := inner.spec
	spec := &regWrapperSpec{
		method:     innerSpec.method,
		handlerPos: innerSpec.handlerPos,
	}
	if spec.handlerPos < 1 {
		spec.handlerPos = 1
	}
	lw := &localRegWrapper{
		spec:        spec,
		fnNode:      fn,
		fnID:        fnID,
		innerRegIdx: -1,
	}

	if innerSpec.receiverSrc.kind == wrapSrcNone {
		spec.receiverConcrete = innerSpec.receiverConcrete
		spec.receiverOrigin = innerSpec.receiverOrigin
		spec.receiverOriginFile = innerSpec.receiverOriginFile
		spec.receiverFallback = innerSpec.receiverFallback
	} else {
		rNode, rComp, hasComp, missing, opaque := resolveInnerField(innerSpec.receiverSrc)
		if opaque || missing {
			return nil
		}
		if hasComp {
			spec.receiverSrc = rComp
			spec.receiverFallback = innerSpec.receiverFallback
		} else if rSrc, ok := resolveParam(rNode); ok {
			spec.receiverSrc = rSrc
			spec.receiverFallback = innerSpec.receiverFallback
		} else if innerSpec.receiverSrc.paramIdx < len(call.argValues) {
			av := call.argValues[innerSpec.receiverSrc.paramIdx]
			if innerSpec.receiverSrc.kind == wrapSrcParam {
				switch {
				case av.role == server:
					spec.receiverConcrete = true
				case av.origin.kind != originNone && (av.origin.kind != originParam || av.origin.fnID != fnID):
					spec.receiverOrigin = av.origin
					spec.receiverOriginFile = f.path
					spec.receiverFallback = innerSpec.receiverFallback
				default:
					return nil
				}
			} else if po, ok := av.objOriginProps[innerSpec.receiverSrc.field]; ok {
				switch {
				case po.kind == originConcrete && po.role == server:
					spec.receiverConcrete = true
				case po.kind != originNone && (po.kind != originParam || po.fnID != fnID):
					spec.receiverOrigin = po
					spec.receiverOriginFile = f.path
					spec.receiverFallback = innerSpec.receiverFallback
				default:
					return nil
				}
			} else {
				return nil
			}
		} else {
			return nil
		}
	}

	if innerSpec.nameSrc.kind == wrapSrcNone {
		return nil
	}
	nameNode, nameComp, hasNameComp, nameMissing, nameOpaque := resolveInnerField(innerSpec.nameSrc)
	if nameOpaque || nameMissing {
		return nil
	}
	if hasNameComp {
		spec.nameSrc = nameComp
	} else if nameSrc, ok := resolveParam(nameNode); ok {
		spec.nameSrc = nameSrc
	} else {
		return nil
	}

	if innerSpec.handlerSrc.kind == wrapSrcNone {
		return nil
	}
	handlerNode, handlerComp, hasHandlerComp, handlerMissing, handlerOpaque := resolveInnerField(innerSpec.handlerSrc)
	if handlerOpaque || handlerMissing {
		return nil
	}
	if hasHandlerComp {
		spec.handlerSrc = handlerComp
		spec.handlerPos = innerSpec.handlerPos
	} else if hSrc, ok := resolveParam(handlerNode); ok {
		spec.handlerSrc = hSrc
		spec.handlerPos = innerSpec.handlerPos
	} else if innerSpec.handlerPos == 1 {
		hSrc, hPos, hOK := f.resolveWrapperHandlerArg(fn, handlerNode, resolveLocal, resolveParam, spec.nameSrc)
		if !hOK {
			return nil
		}
		spec.handlerSrc = hSrc
		spec.handlerPos = hPos
	} else {
		return nil
	}

	bindText := func(
		val *sitter.Node,
		innerDef *string,
		hasFlag *bool,
		srcOut *wrapperArgSource,
		staticOut **string,
		defaultOut **string,
		nodeOut **sitter.Node,
	) bool {
		*hasFlag = true
		if src, sok, defEmpty, defStr := unwrapDefaultParam(val); sok && !defEmpty {
			*srcOut = src
			if defStr != nil {
				*defaultOut = defStr
			} else {
				*defaultOut = innerDef
			}
			return true
		}
		if lit := f.constString(val); lit != nil {
			*staticOut = lit
			*nodeOut = val
			return true
		}
		return false
	}

	bindSchema := func(val *sitter.Node) bool {
		spec.hasSchema = true
		sNode := resolveLocal(val)
		if src, sok, _, defStr := unwrapDefaultParam(sNode); sok && defStr == nil {
			spec.schemaSrc = src
			return true
		}
		if innerArg := f.unwrapZodObjectWrapperArg(sNode); innerArg != nil {
			if src, sok, _, defStr := unwrapDefaultParam(innerArg); sok && defStr == nil {
				spec.schemaSrc = src
				return true
			}
			return false
		}
		if se := f.buildSchemaExpr(sNode, constTrail{}, 0, false); se != nil && (se.hasImport() || isValidToolSchemaKind(se.summary.kind)) {
			spec.staticSchema = se
			lw.staticSchemaNode = sNode
			return true
		}
		return false
	}

	bindAnn := func(val *sitter.Node) bool {
		spec.hasAnn = true
		aNode := resolveLocal(val)
		if src, sok, _, defStr := unwrapDefaultParam(aNode); sok && defStr == nil {
			spec.annSrc = src
			return true
		}
		if kind(aNode) == "object" {
			spec.staticAnn = f.summarizeAnnotations(aNode)
			lw.staticAnnNode = aNode
			return true
		}
		return false
	}

	applyConfigObject := func(objNode *sitter.Node, excluded []string) bool {
		obj := f.object(objNode)
		if !obj.complete {
			return false
		}
		for _, key := range slices.Sorted(maps.Keys(obj.values)) {
			if slices.Contains(excluded, key) {
				continue
			}
			val := resolveLocal(obj.values[key])
			switch key {
			case "description":
				if !bindText(val, nil, &spec.hasDesc, &spec.descSrc, &spec.staticDesc, &spec.descDefault, &lw.staticDescNode) {
					return false
				}
			case "title":
				if !bindText(val, nil, &spec.hasTitle, &spec.titleSrc, &spec.staticTitle, &spec.titleDefault, &lw.staticTitleNode) {
					return false
				}
			case "inputSchema":
				if !bindSchema(val) {
					return false
				}
			case "annotations":
				if !bindAnn(val) {
					return false
				}
			case "outputSchema", "_meta", "icons", "execution":
			default:
				return false
			}
		}
		return true
	}

	composeTextField := func(
		innerHas bool,
		innerSrc wrapperArgSource,
		innerStatic *string,
		innerDefault *string,
		innerNode *sitter.Node,
		hasOut *bool,
		srcOut *wrapperArgSource,
		staticOut **string,
		defaultOut **string,
		nodeOut **sitter.Node,
	) bool {
		if !innerHas {
			return true
		}
		if innerSrc.kind == wrapSrcNone {
			*hasOut = true
			*staticOut = innerStatic
			*nodeOut = innerNode
			return true
		}
		node, comp, hasComp, missing, opaque := resolveInnerField(innerSrc)
		if opaque {
			return false
		}
		if missing || (!hasComp && kind(unwrapExpr(node)) == "null") {
			return innerDefault == nil
		}
		if hasComp {
			*hasOut = true
			*srcOut = comp
			*defaultOut = innerDefault
			return true
		}
		return bindText(node, innerDefault, hasOut, srcOut, staticOut, defaultOut, nodeOut)
	}

	switch innerSpec.method {
	case "registerTool":
		if innerSpec.configWholeSrc.kind != wrapSrcNone {
			cfgNode, cfgComp, hasCfgComp, cfgMissing, cfgOpaque := resolveInnerField(innerSpec.configWholeSrc)
			if cfgOpaque {
				return nil
			}
			if !cfgMissing {
				if hasCfgComp {
					spec.configWholeSrc = cfgComp
					spec.configWholeExcluded = slices.Clone(innerSpec.configWholeExcluded)
				} else if cfgSrc, ok := resolveParam(cfgNode); ok {
					spec.configWholeSrc = cfgSrc
					spec.configWholeExcluded = slices.Clone(innerSpec.configWholeExcluded)
				} else {
					switch kind(cfgNode) {
					case "identifier":
						restBind, isRest := restConfigMap[f.text(cfgNode)]
						if !isRest {
							return nil
						}
						spec.configWholeSrc = wrapperArgSource{kind: wrapSrcParam, paramIdx: restBind.paramIdx}
						merged := append([]string(nil), restBind.excluded...)
						merged = append(merged, innerSpec.configWholeExcluded...)
						slices.Sort(merged)
						spec.configWholeExcluded = slices.Compact(merged)
					case "object":
						if !applyConfigObject(cfgNode, innerSpec.configWholeExcluded) {
							return nil
						}
					default:
						return nil
					}
				}
			}
		} else {
			if !composeTextField(innerSpec.hasDesc, innerSpec.descSrc, innerSpec.staticDesc, innerSpec.descDefault, inner.staticDescNode,
				&spec.hasDesc, &spec.descSrc, &spec.staticDesc, &spec.descDefault, &lw.staticDescNode) {
				return nil
			}
			if !composeTextField(innerSpec.hasTitle, innerSpec.titleSrc, innerSpec.staticTitle, innerSpec.titleDefault, inner.staticTitleNode,
				&spec.hasTitle, &spec.titleSrc, &spec.staticTitle, &spec.titleDefault, &lw.staticTitleNode) {
				return nil
			}
			if innerSpec.hasSchema {
				if innerSpec.schemaSrc.kind == wrapSrcNone {
					spec.hasSchema = true
					spec.staticSchema = innerSpec.staticSchema
					lw.staticSchemaNode = inner.staticSchemaNode
				} else {
					sNode, sComp, hasComp, missing, opaque := resolveInnerField(innerSpec.schemaSrc)
					if opaque {
						return nil
					}
					if !missing && (hasComp || kind(unwrapExpr(sNode)) != "null") {
						if hasComp {
							spec.hasSchema = true
							spec.schemaSrc = sComp
						} else if !bindSchema(sNode) {
							return nil
						}
					}
				}
			}
			if innerSpec.hasAnn {
				if innerSpec.annSrc.kind == wrapSrcNone {
					spec.hasAnn = true
					spec.staticAnn = innerSpec.staticAnn
					lw.staticAnnNode = inner.staticAnnNode
				} else {
					aNode, aComp, hasComp, missing, opaque := resolveInnerField(innerSpec.annSrc)
					if opaque {
						return nil
					}
					if !missing && (hasComp || kind(unwrapExpr(aNode)) != "null") {
						if hasComp {
							spec.hasAnn = true
							spec.annSrc = aComp
						} else if !bindAnn(aNode) {
							return nil
						}
					}
				}
			}
		}

	case "tool":
		for i, mid := range innerSpec.toolMidArgs {
			if mid.kind != wrapMidParam {
				spec.toolMidArgs = append(spec.toolMidArgs, mid)
				var staticNode *sitter.Node
				if i < len(inner.toolStaticMids) {
					staticNode = inner.toolStaticMids[i]
				}
				lw.toolStaticMids = append(lw.toolStaticMids, staticNode)
				continue
			}
			mNode, mComp, hasComp, missing, opaque := resolveInnerField(mid.src)
			if opaque {
				return nil
			}
			if missing {
				continue
			}
			if hasComp {
				spec.toolMidArgs = append(spec.toolMidArgs, wrapperMidArg{kind: wrapMidParam, src: mComp})
				lw.toolStaticMids = append(lw.toolStaticMids, nil)
				continue
			}
			mNode = resolveLocal(mNode)
			if src, sok := resolveParam(mNode); sok {
				spec.toolMidArgs = append(spec.toolMidArgs, wrapperMidArg{kind: wrapMidParam, src: src})
				lw.toolStaticMids = append(lw.toolStaticMids, nil)
				continue
			}
			if lit := f.constString(mNode); lit != nil {
				spec.toolMidArgs = append(spec.toolMidArgs, wrapperMidArg{kind: wrapMidStaticString, staticStr: *lit})
				lw.toolStaticMids = append(lw.toolStaticMids, mNode)
				continue
			}
			if kind(mNode) == "object" && isHintsOnlyObject(f, mNode) {
				spec.toolMidArgs = append(spec.toolMidArgs, wrapperMidArg{kind: wrapMidStaticAnn, ann: f.summarizeAnnotations(mNode)})
				lw.toolStaticMids = append(lw.toolStaticMids, mNode)
				continue
			}
			if se := f.buildSchemaExpr(mNode, constTrail{}, 0, false); isUsableOverloadSchema(se) {
				spec.toolMidArgs = append(spec.toolMidArgs, wrapperMidArg{kind: wrapMidStaticSchema, schema: se})
				lw.toolStaticMids = append(lw.toolStaticMids, mNode)
				continue
			}
			return nil
		}

	default:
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
	if f.escapedFns[fn.Id()] && inner.fnNode != nil {
		if f.escapedFns == nil {
			f.escapedFns = make(map[uintptr]bool)
		}
		f.escapedFns[inner.fnNode.Id()] = true
	}
	if f.wrapperTables == nil {
		f.wrapperTables = make(map[uint64]*wrapperTable)
	}
	f.wrapperTables[lw.fnID] = &wrapperTable{delegateInnerFnID: inner.fnID}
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
			if f.mutatedFns[info.fn.Id()] || f.mutated[info.fn.Id()] || f.mutated[info.node.Id()] {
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
			if prev := f.wrapperTables[entry.fnID]; prev != nil && prev.delegateInnerFnID != 0 {
				table.delegateInnerFnID = prev.delegateInnerFnID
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
	if kind(obj) != "object" || f.mutated[obj.Id()] || slices.Contains(trail, obj.Id()) {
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
			name := f.propertyKeyText(item.ChildByFieldName("name"))
			if name == "" {
				return false
			}
			if hasToken(item, "get") || hasToken(item, "set") {
				table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpDelete, prop: name})
				continue
			}
			entry, ok := f.tableEntryForValue(item, env)
			if !ok {
				table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpDelete, prop: name})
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
				table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpDelete, prop: name})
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
				table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpDelete, prop: name})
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
	if v == nil || f.mutated[v.Id()] {
		return nil, false
	}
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
			if f.isMutatedImport(b.ref) {
				return nil, false
			}
			return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: b.ref}}, true
		}
		if b.constant != nil {
			return f.buildSpreadOps(b.constant, env, trail, depth+1)
		}
		return nil, false
	case "member_expression":
		rb := f.reference(v, env)
		if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" && !f.isMutatedImport(rb.ref) {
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
			if b.handler != nil && !f.mutatedFns[b.handler.Id()] && !f.mutated[b.handler.Id()] {
				if fnID := f.fnID(b.handler); fnID != 0 {
					return []wrapperTableOp{{kind: wrapTableOpSpreadLocalFactory, localFnID: fnID}}, true
				}
			}
			if b.constant != nil {
				if fn := unwrapExpr(b.constant); isFunction(fn) && !f.mutatedFns[fn.Id()] && !f.mutated[fn.Id()] {
					if fnID := f.fnID(fn); fnID != 0 {
						return []wrapperTableOp{{kind: wrapTableOpSpreadLocalFactory, localFnID: fnID}}, true
					}
				}
			}
			if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" && !f.isMutatedImport(b.ref) {
				return []wrapperTableOp{{kind: wrapTableOpSpreadImport, ref: b.ref}}, true
			}
		case "member_expression":
			rb := f.reference(callee, env)
			if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" && !f.isMutatedImport(rb.ref) {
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
	if v == nil || f.mutated[v.Id()] {
		return wrapperTableEntry{}, false
	}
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
		if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" && !f.isMutatedImport(b.ref) {
			return wrapperTableEntry{imported: b.ref}, true
		}
	case "member_expression":
		rb := f.reference(v, env)
		if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" && !f.isMutatedImport(rb.ref) {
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
			if !f.isMutatedImport(cand.ref) {
				exp.imported = cand.ref
			}
		case cand.node != nil:
			node := unwrapExpr(cand.node)
			if node == nil || f.mutated[node.Id()] {
				continue
			}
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
						case b.handler != nil && !f.mutatedFns[b.handler.Id()] && !f.mutated[b.handler.Id()]:
							exp.fnID = f.fnID(b.handler)
						case b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" && !f.isMutatedImport(b.ref):
							exp.imported = b.ref
						case b.constant != nil:
							inner := unwrapExpr(b.constant)
							if inner != nil && !f.mutated[inner.Id()] {
								if isFunction(inner) && !f.mutatedFns[inner.Id()] {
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
			if table := mod.wrapperTables[exp.fnID]; table != nil && len(table.ops) > 0 {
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
	entries := make(map[string]wrapperTableEntry)
	if !evalWrapperTableInto(index, mod, table, stack, depth, budget, entries) {
		return nil, false
	}
	return entries, true
}

func evalWrapperTableInto(index moduleIndex, mod *moduleSummary, table *wrapperTable, stack []*wrapperTable, depth int, budget *int, entries map[string]wrapperTableEntry) bool {
	if mod == nil || table == nil || depth > maxPropDepth || *budget < 0 || slices.Contains(stack, table) {
		return false
	}
	*budget -= 16
	if *budget < 0 {
		return false
	}
	if len(table.ops) > maxWrapperTableOps {
		return false
	}
	next := append(append([]*wrapperTable(nil), stack...), table)
	for _, op := range table.ops {
		if *budget < 0 {
			return false
		}
		switch op.kind {
		case wrapTableOpProp:
			entry, ok := tableEntryResolved(index, op.entry, budget)
			if !ok {
				delete(entries, op.prop)
				continue
			}
			entries[op.prop] = entry
		case wrapTableOpDelete:
			delete(entries, op.prop)
		case wrapTableOpSpreadLocalFactory:
			target := mod.wrapperTables[op.localFnID]
			if target == nil || len(target.ops) == 0 {
				return false
			}
			if !evalWrapperTableInto(index, mod, target, next, depth+1, budget, entries) {
				return false
			}
		case wrapTableOpSpreadImport:
			tmod, target, ok := resolveWrapperTableExport(index, op.ref, nil, budget)
			if !ok {
				return false
			}
			if !evalWrapperTableInto(index, tmod, target, next, depth+1, budget, entries) {
				return false
			}
		}
	}
	return true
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
	var recvNode *sitter.Node
	var instance serverInstanceKey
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
		recvNode = obj
		recvKind, localFnID, ref, objectNode, instance = f.classifyPropertyReceiver(obj, env)
	case "identifier":
		b, ok := env.lookup(f.text(callee))
		if !ok || b.mutable || b.tableOrigin.kind != originFactoryCall || b.tableProp == "" || b.tableProp == "*" {
			return
		}
		prop = b.tableProp
		recvNode = callee
		instance = b.tableOrigin.instance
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
		recvNode:   recvNode,
		instance:   instance,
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

func (f *sourceFile) classifyPropertyReceiver(obj *sitter.Node, env *scope) (wrapperPropertyReceiverKind, uint64, importRef, *sitter.Node, serverInstanceKey) {
	if obj == nil || f.mutated[obj.Id()] {
		return propRecvNone, 0, importRef{}, nil, serverInstanceKey{}
	}
	rb := f.value(obj, env)
	if !rb.mutable && rb.origin.kind == originFactoryCall {
		if rb.origin.localFnID != 0 {
			return propRecvLocalFactory, rb.origin.localFnID, importRef{}, nil, rb.origin.instance
		}
		if rb.origin.ref.file != "" && rb.origin.ref.name != "" && rb.origin.ref.name != "*" && !f.isMutatedImport(rb.origin.ref) {
			return propRecvImport, 0, rb.origin.ref, nil, rb.origin.instance
		}
	}
	if kind(obj) == "identifier" {
		if b, ok := env.lookup(f.text(obj)); ok && !b.mutable {
			if b.origin.kind == originFactoryCall {
				if b.origin.localFnID != 0 {
					return propRecvLocalFactory, b.origin.localFnID, importRef{}, nil, b.origin.instance
				}
				if b.origin.ref.file != "" && b.origin.ref.name != "" && b.origin.ref.name != "*" && !f.isMutatedImport(b.origin.ref) {
					return propRecvImport, 0, b.origin.ref, nil, b.origin.instance
				}
			}
			if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" && !f.isMutatedImport(b.ref) {
				return propRecvImport, 0, b.ref, nil, b.origin.instance
			}
			if b.constant != nil {
				if objNode := unwrapExpr(b.constant); kind(objNode) == "object" && !f.mutated[objNode.Id()] {
					return propRecvLocalObject, 0, importRef{}, objNode, serverInstanceKey{}
				}
			}
		}
	}
	if !rb.mutable {
		if rb.ref.file != "" && rb.ref.name != "" && rb.ref.name != "*" && !f.isMutatedImport(rb.ref) {
			return propRecvImport, 0, rb.ref, nil, rb.origin.instance
		}
		if rb.constant != nil {
			if objNode := unwrapExpr(rb.constant); kind(objNode) == "object" && !f.mutated[objNode.Id()] {
				return propRecvLocalObject, 0, importRef{}, objNode, serverInstanceKey{}
			}
		}
	}
	return propRecvNone, 0, importRef{}, nil, serverInstanceKey{}
}

type propLocalStatus uint8

const (
	propLocalInvalid propLocalStatus = iota
	propLocalValid
	propLocalUnknown
)

func (f *sourceFile) localTableResolvesProp(table *wrapperTable, prop string, visited []*wrapperTable, depth int) bool {
	return f.localTablePropStatus(table, prop, visited, depth) == propLocalValid
}

func (f *sourceFile) localTablePropStatus(table *wrapperTable, prop string, visited []*wrapperTable, depth int) propLocalStatus {
	if table == nil || depth > maxPropDepth || f.remaining < 0 || slices.Contains(visited, table) {
		return propLocalUnknown
	}
	f.remaining -= 4
	if f.remaining < 0 {
		return propLocalUnknown
	}
	next := append(append([]*wrapperTable(nil), visited...), table)
	status := propLocalInvalid
	for _, op := range table.ops {
		switch op.kind {
		case wrapTableOpProp:
			if op.prop == prop {
				if op.entry.spec != nil {
					status = propLocalValid
				} else {
					status = propLocalUnknown
				}
			}
		case wrapTableOpDelete:
			if op.prop == prop {
				status = propLocalInvalid
			}
		case wrapTableOpSpreadLocalFactory:
			if f.wrapperTables == nil {
				status = propLocalUnknown
				continue
			}
			sub := f.wrapperTables[op.localFnID]
			if sub == nil || len(sub.ops) == 0 {
				status = propLocalUnknown
				continue
			}
			subStatus := f.localTablePropStatus(sub, prop, next, depth+1)
			switch subStatus {
			case propLocalValid:
				status = propLocalValid
			case propLocalUnknown:
				status = propLocalUnknown
			}
		case wrapTableOpSpreadImport:
			status = propLocalUnknown
		}
	}
	return status
}

func (f *sourceFile) wrapperReceiverMutated(pc wrapperPropertyCallNode, mutatedInstances map[serverInstanceKey]bool) bool {
	if pc.instance != (serverInstanceKey{}) && mutatedInstances[pc.instance] {
		return true
	}
	if pc.kind == propRecvImport && pc.ref.file != "" && f.isMutatedImport(pc.ref) {
		return true
	}
	if pc.objectNode != nil && f.mutated[pc.objectNode.Id()] {
		return true
	}
	if pc.recvNode != nil {
		if f.mutated[pc.recvNode.Id()] {
			return true
		}
		if kind(pc.recvNode) == "identifier" || kind(pc.recvNode) == "shorthand_property_identifier" {
			if f.constRefs[pc.recvNode.Id()] != nil && f.constantValue(pc.recvNode) == nil {
				return true
			}
			if ref := f.importRefs[pc.recvNode.Id()]; ref.file != "" && f.isMutatedImport(ref) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) materializeWrapperPropertyCalls() {
	if len(f.wrapperPropertyCallNodes) == 0 {
		return
	}
	mutatedInstances := make(map[serverInstanceKey]bool)
	for ptr, id := range f.instanceIDs {
		if f.mutated[ptr] {
			mutatedInstances[serverInstanceKey{file: f.path, id: id}] = true
		}
	}
	for _, pc := range f.wrapperPropertyCallNodes {
		if f.remaining < 0 {
			return
		}
		f.remaining -= 16
		if f.wrapperReceiverMutated(pc, mutatedInstances) {
			continue
		}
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
		switch pc.kind {
		case propRecvLocalObject:
			if pc.objectNode == nil {
				continue
			}
			tbl := f.objectTable(pc.objectNode)
			if tbl == nil {
				continue
			}
			entry.localTable = tbl
			if f.localTableResolvesProp(tbl, pc.prop, nil, 0) {
				if f.suppressedRegCalls == nil {
					f.suppressedRegCalls = make(map[uintptr]bool)
				}
				f.suppressedRegCalls[pc.call.Id()] = true
			}
		case propRecvLocalFactory:
			if f.wrapperTables == nil {
				continue
			}
			tbl := f.wrapperTables[pc.localFnID]
			if tbl == nil || len(tbl.ops) == 0 {
				continue
			}
			if f.localTableResolvesProp(tbl, pc.prop, nil, 0) {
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
	if obj == nil || f.mutated[obj.Id()] {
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

func (m *moduleSummary) removeUnresolvedReceiverGapAt(site model.Location) {
	if len(m.result.UnresolvedRegistrations) == 0 {
		return
	}
	for i, u := range m.result.UnresolvedRegistrations {
		if u.Path == site.Path && u.Line == site.StartLine && u.Reason == "unresolved_server_receiver" {
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations[:i], m.result.UnresolvedRegistrations[i+1:]...)
			return
		}
	}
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
					if tbl := mod.wrapperTables[pc.localFnID]; tbl != nil && len(tbl.ops) > 0 {
						table = tbl
					}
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
			if pc.kind == propRecvLocalObject {
				mod.removeUnresolvedReceiverGapAt(pc.site)
			}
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
	propagateDelegatedWrapperCalls(files, index, called)
}

func propagateDelegatedWrapperCalls(files []string, index moduleIndex, called map[wrapperKey]bool) {
	changed := true
	for changed {
		changed = false
		for _, file := range files {
			mod := index[file]
			if mod == nil || len(mod.wrapperTables) == 0 {
				continue
			}
			for _, outerFnID := range slices.Sorted(maps.Keys(mod.wrapperTables)) {
				tbl := mod.wrapperTables[outerFnID]
				if tbl == nil || tbl.delegateInnerFnID == 0 {
					continue
				}
				if !called[wrapperKey{file: file, fnID: outerFnID}] {
					continue
				}
				innerKey := wrapperKey{file: file, fnID: tbl.delegateInnerFnID}
				if !called[innerKey] {
					called[innerKey] = true
					if mod.calledLocalWrappers == nil {
						mod.calledLocalWrappers = make(map[uint64]bool)
					}
					mod.calledLocalWrappers[tbl.delegateInnerFnID] = true
					changed = true
				}
			}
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
