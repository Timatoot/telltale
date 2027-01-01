package typescript

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxWrapperTableOps          = 64
	maxWrapperTableBindings     = 32
	maxWrapperPropagationRounds = 16
)

type wrapperTypeRef struct {
	localType string
	ref       importRef
}

type wrapperTypeKey struct {
	file string
	name string
}

type typedWrapperTable struct {
	file     string
	fnID     uint64
	table    *wrapperTable
	conflict bool
}

type wrapperParamTypeRef struct {
	slot propParamSlot
	ref  wrapperTypeRef
}

type wrapperCallbackTarget struct {
	file string
	fnID uint64
	ref  importRef
}

type wrapperObjectMember struct {
	key      string
	spread   bool
	origin   serverOrigin
	callback *wrapperCallbackTarget
}

type wrapperCallArgSummary struct {
	paramIdx int
	origin   serverOrigin
	members  []wrapperObjectMember
	callback *wrapperCallbackTarget
	opaque   bool
}

type wrapperCallEdge struct {
	site      model.Location
	localFnID uint64
	imported  importRef
	args      []wrapperCallArgSummary
}

type helperTemplateKind uint8

const (
	helperTmplUnknown helperTemplateKind = iota
	helperTmplSource
	helperTmplObject
	helperTmplSchema
	helperTmplOutputSchema
	helperTmplCallback
	helperTmplAnnotation
)

type helperArgTemplate struct {
	kind            helperTemplateKind
	src             wrapperArgSource
	staticStr       *string
	schemaSrc       wrapperArgSource
	schemaStatic    *schemaExpr
	rawOutputSchema json.RawMessage
	ann             *annotationSummary
	fields          map[string]*helperArgTemplate
	handlerSrc      wrapperArgSource
	handlerPos      int
}

type wrapperHelperTemplate struct {
	fnID     uint64
	prop     string
	recvSlot propParamSlot
	args     []*helperArgTemplate
}

type wrapperHelperCall struct {
	site        model.Location
	targetFnID  uint64
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	args        []*wrapperCallArg
}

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
	wrapTableOpClear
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
	fnID              uint64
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
	propRecvParam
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
	recvOrigin  serverOrigin
	recvSlot    propParamSlot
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
	recvSlot    propParamSlot
	ownerFnID   uint64
	loopSpec    *loopRegSpec
	loopList    *toolListExpr
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	args        []*wrapperCallArg
}

func (f *sourceFile) noteDeclaredType(name string) {
	if name == "" {
		return
	}
	if f.declaredTypes == nil {
		f.declaredTypes = make(map[string]bool)
	}
	f.declaredTypes[name] = true
}

// namedTypeRef extracts a named interface/type reference from a TS type node,
// stripping generic arguments so McpRegistrationContext<Env> resolves to
// McpRegistrationContext.
func (f *sourceFile) namedTypeRef(typeNode *sitter.Node, env *scope) (wrapperTypeRef, bool) {
	if typeNode == nil || env == nil {
		return wrapperTypeRef{}, false
	}
	t := typeNode
	if kind(t) == "type_annotation" {
		t = first(t)
	}
	t = unwrapTSType(t)
	if kind(t) == "generic_type" {
		t = unwrapTSType(t.ChildByFieldName("name"))
	}
	switch kind(t) {
	case "type_identifier":
		name := f.text(t)
		if name == "" {
			return wrapperTypeRef{}, false
		}
		for s := env; s != nil; s = s.parent {
			if s.shadowedTypeParams[name] {
				return wrapperTypeRef{}, false
			}
			if _, ok := s.typeAliases[name]; ok {
				return wrapperTypeRef{localType: name}, true
			}
			if tb, ok := s.typeImports[name]; ok {
				if tb.ref.file != "" && tb.ref.name != "" && tb.ref.name != "*" {
					return wrapperTypeRef{ref: tb.ref}, true
				}
				if tb.ref.file != "" && (tb.ref.name == "" || tb.ref.name == "*") {
					return wrapperTypeRef{ref: importRef{file: tb.ref.file, name: name}}, true
				}
				return wrapperTypeRef{}, false
			}
			if b, ok := s.names[name]; ok && b.typeClass.imported.file != "" {
				return wrapperTypeRef{ref: b.typeClass.imported}, true
			}
		}
	case "nested_type_identifier":
		mod := t.ChildByFieldName("module")
		nameNode := t.ChildByFieldName("name")
		if kind(mod) == "identifier" && nameNode != nil {
			modName := f.text(mod)
			for s := env; s != nil; s = s.parent {
				if tb, ok := s.typeImports[modName]; ok {
					if tb.ref.file != "" && (tb.ref.name == "" || tb.ref.name == "*") {
						return wrapperTypeRef{ref: importRef{file: tb.ref.file, name: f.text(nameNode)}}, true
					}
					return wrapperTypeRef{}, false
				}
				if b, ok := s.names[modName]; ok && b.ref.file != "" && (b.ref.name == "" || b.ref.name == "*") {
					return wrapperTypeRef{ref: importRef{file: b.ref.file, name: f.text(nameNode)}}, true
				}
			}
		}
	}
	return wrapperTypeRef{}, false
}

func (f *sourceFile) recordWrapperParamType(param *sitter.Node, fnID uint64, pos int, env *scope) {
	if param == nil || fnID == 0 || f.remaining < 0 {
		return
	}
	if kind(param) != "required_parameter" && kind(param) != "optional_parameter" {
		return
	}
	typeNode := param.ChildByFieldName("type")
	ref, ok := f.namedTypeRef(typeNode, env)
	if !ok {
		return
	}
	f.remaining -= 16
	if f.remaining < 0 {
		return
	}
	f.wrapperParamTypeRefs = append(f.wrapperParamTypeRefs, wrapperParamTypeRef{
		slot: propParamSlot{file: f.path, fnID: fnID, paramIdx: pos},
		ref:  ref,
	})
}

func (f *sourceFile) recordWrapperReturnType(fn *sitter.Node, env *scope) {
	if fn == nil || f.remaining < 0 {
		return
	}
	ref, ok := f.namedTypeRef(fn.ChildByFieldName("return_type"), env)
	if !ok {
		return
	}
	fnID := f.fnID(fn)
	if fnID == 0 {
		return
	}
	f.remaining -= 16
	if f.remaining < 0 {
		return
	}
	if f.wrapperReturnTypeRefs == nil {
		f.wrapperReturnTypeRefs = make(map[uint64]wrapperTypeRef)
	}
	f.wrapperReturnTypeRefs[fnID] = ref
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

	paramAliases := make(map[string]wrapperArgSource)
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
			if src, ok := paramAliases[f.text(n)]; ok {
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
	f.scanWrapperHelperDestructure(body, call.call.StartByte(), resolveParam, paramAliases, paramNames, badNames)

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
			if baseSrc, ok := f.spreadConfigBaseSource(objNode, resolveParam); ok && baseSrc.kind == wrapSrcParam {
				return nil, wrapperArgSource{kind: wrapSrcParamField, paramIdx: baseSrc.paramIdx, field: src.field}, true, false, false
			}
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
		}
		if se := f.buildSchemaExpr(sNode, constTrail{}, 0, false); se != nil && (se.hasImport() || isValidToolSchemaKind(se.summary.kind)) {
			spec.staticSchema = se
			lw.staticSchemaNode = sNode
			return true
		}
		return false
	}

	bindOutputSchema := func(val *sitter.Node) bool {
		spec.hasOutputSchema = true
		oNode := resolveLocal(val)
		if src, sok, _, defStr := unwrapDefaultParam(oNode); sok && defStr == nil {
			spec.outputSchemaSrc = src
			return true
		}
		if raw := f.captureRawJSONSchema(oNode); len(raw) > 0 {
			spec.staticOutputSchema = raw
		}
		return true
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
		if len(excluded) == 0 {
			if baseSrc, ok := f.spreadConfigBaseSource(objNode, resolveParam); ok {
				spec.configWholeSrc = baseSrc
				if obj := f.object(objNode); obj.values["outputSchema"] != nil {
					bindOutputSchema(obj.values["outputSchema"])
				}
				return true
			}
		}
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
			case "outputSchema":
				if !bindOutputSchema(val) {
					return false
				}
			case "annotations":
				if !bindAnn(val) {
					return false
				}
			case "_meta", "icons", "execution":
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
			if innerSpec.hasOutputSchema {
				spec.hasOutputSchema = true
				if innerSpec.outputSchemaSrc.kind == wrapSrcNone {
					if len(innerSpec.staticOutputSchema) > 0 {
						spec.staticOutputSchema = slices.Clone(innerSpec.staticOutputSchema)
					}
				} else {
					oNode, oComp, hasComp, missing, opaque := resolveInnerField(innerSpec.outputSchemaSrc)
					if opaque {
						return nil
					}
					if !missing && (hasComp || kind(unwrapExpr(oNode)) != "null") {
						if hasComp {
							spec.outputSchemaSrc = oComp
						} else if src, sok := resolveParam(oNode); sok {
							spec.outputSchemaSrc = src
						} else if oNode != nil {
							if raw := f.captureRawJSONSchema(oNode); len(raw) > 0 {
								spec.staticOutputSchema = raw
							}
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
	f.wrapperTables[lw.fnID] = &wrapperTable{delegateInnerFnID: inner.fnID, fnID: lw.fnID}
	return lw
}

func resolveDeclaredTypeKey(index moduleIndex, file, name string, stack []importRef, depth int, budget *int) (wrapperTypeKey, bool) {
	if depth > maxPropDepth || file == "" || name == "" || *budget < 0 {
		return wrapperTypeKey{}, false
	}
	*budget -= 16
	if *budget < 0 {
		return wrapperTypeKey{}, false
	}
	mod := index[file]
	if mod == nil {
		return wrapperTypeKey{}, false
	}
	if mod.declaredTypes[name] {
		return wrapperTypeKey{file: file, name: name}, true
	}
	if exp, ok := mod.typeExports[name]; ok {
		if exp.imported.file != "" && exp.imported.name != "" && exp.imported.name != "*" {
			if slices.Contains(stack, exp.imported) {
				return wrapperTypeKey{}, false
			}
			next := append(append([]importRef(nil), stack...), exp.imported)
			return resolveDeclaredTypeKey(index, exp.imported.file, exp.imported.name, next, depth+1, budget)
		}
		if exp.ctor != unknown {
			return wrapperTypeKey{}, false
		}
	}
	if name == "default" {
		return wrapperTypeKey{}, false
	}
	stars := make([]string, 0, len(mod.stars)+len(mod.typeStars))
	stars = append(stars, mod.stars...)
	stars = append(stars, mod.typeStars...)
	slices.Sort(stars)
	stars = slices.Compact(stars)
	var found wrapperTypeKey
	ok := false
	for _, star := range stars {
		ref := importRef{file: star, name: name}
		if slices.Contains(stack, ref) {
			continue
		}
		next := append(append([]importRef(nil), stack...), ref)
		key, starOK := resolveDeclaredTypeKey(index, star, name, next, depth+1, budget)
		if *budget < 0 {
			return wrapperTypeKey{}, false
		}
		if !starOK {
			continue
		}
		if ok && found != key {
			return wrapperTypeKey{}, false
		}
		found, ok = key, true
	}
	return found, ok
}

func resolveWrapperTypeRefKey(index moduleIndex, modPath string, ref wrapperTypeRef, budget *int) (wrapperTypeKey, bool) {
	if ref.ref.file != "" {
		name := ref.ref.name
		if name == "" || name == "*" {
			return wrapperTypeKey{}, false
		}
		return resolveDeclaredTypeKey(index, ref.ref.file, name, nil, 0, budget)
	}
	if ref.localType != "" {
		return resolveDeclaredTypeKey(index, modPath, ref.localType, nil, 0, budget)
	}
	return wrapperTypeKey{}, false
}

func buildTypedWrapperTables(files []string, index moduleIndex) map[wrapperTypeKey]*typedWrapperTable {
	out := make(map[wrapperTypeKey]*typedWrapperTable)
	sortedFiles := slices.Clone(files)
	slices.Sort(sortedFiles)
	for _, file := range sortedFiles {
		mod := index[file]
		if mod == nil || len(mod.wrapperTables) == 0 || len(mod.wrapperReturnTypeRefs) == 0 {
			continue
		}
		for _, fnID := range slices.Sorted(maps.Keys(mod.wrapperTables)) {
			if mod.remaining < 0 {
				break
			}
			table := mod.wrapperTables[fnID]
			if table == nil || len(table.ops) == 0 {
				continue
			}
			ref, ok := mod.wrapperReturnTypeRefs[fnID]
			if !ok {
				continue
			}
			key, ok := resolveWrapperTypeRefKey(index, mod.path, ref, &mod.remaining)
			if !ok {
				continue
			}
			entry := &typedWrapperTable{file: mod.path, fnID: fnID, table: table}
			if prev, exists := out[key]; exists {
				if prev.conflict {
					continue
				}
				if prev.file == entry.file && prev.fnID == entry.fnID {
					continue
				}
				out[key] = &typedWrapperTable{conflict: true}
				continue
			}
			out[key] = entry
		}
	}
	return out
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
			table.fnID = entry.fnID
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
		if f.remaining < 0 {
			return false
		}
		// An opaque spread may overwrite any previously known property.
		// Later explicit properties remain trustworthy; earlier ones do not.
		table.ops = append(table.ops, wrapperTableOp{kind: wrapTableOpClear})
		return true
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
		case wrapTableOpClear:
			clear(entries)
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
	var recvOrigin serverOrigin
	var recvSlot propParamSlot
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
		if recvKind == propRecvNone {
			rb := f.value(obj, env)
			if !rb.mutable && rb.origin.fnID != 0 &&
				(rb.origin.kind == originParam || rb.origin.kind == originParamProp) {
				recvKind = propRecvParam
				recvOrigin = rb.origin
				recvSlot = propParamSlot{
					file: f.path, fnID: rb.origin.fnID, paramIdx: rb.origin.paramIdx, prop: rb.origin.prop,
				}
				instance = rb.origin.instance
			}
		}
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
	if len(f.wrapperPropertyCallNodes) >= 4096 {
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
		recvOrigin: recvOrigin,
		recvSlot:   recvSlot,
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
		case wrapTableOpClear:
			status = propLocalInvalid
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
			recvSlot:    pc.recvSlot,
			inLoop:      pc.inLoop,
			hasSpread:   pc.hasSpread,
			tooManyArgs: pc.tooManyArgs,
		}
		if pc.owner != nil && isFunction(pc.owner) {
			entry.ownerFnID = f.fnID(pc.owner)
		}
		if pc.kind == propRecvParam && pc.inLoop {
			if spec, listExpr := f.matchStaticWrapperLoopCall(pc.call); spec != nil {
				entry.loopSpec = spec
				entry.loopList = listExpr
			}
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
		} else if pc.kind == propRecvParam && entry.loopSpec != nil {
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

// --- Wrapper dataflow summaries (CST-free after parse) ---

func (f *sourceFile) wrapperCallbackTargetFromNode(n *sitter.Node, env *scope) *wrapperCallbackTarget {
	n = unwrapExpr(n)
	if n == nil {
		return nil
	}
	if isFunction(n) {
		if id := f.fnID(n); id != 0 {
			return &wrapperCallbackTarget{file: f.path, fnID: id}
		}
		return nil
	}
	switch kind(n) {
	case "identifier", "shorthand_property_identifier", "member_expression":
	default:
		return nil
	}
	b := f.reference(n, env)
	if b.mutable {
		return nil
	}
	if b.handler != nil {
		if id := f.fnID(b.handler); id != 0 {
			return &wrapperCallbackTarget{file: f.path, fnID: id}
		}
	}
	if b.constant != nil {
		if fn := unwrapExpr(b.constant); isFunction(fn) {
			if id := f.fnID(fn); id != 0 {
				return &wrapperCallbackTarget{file: f.path, fnID: id}
			}
		}
	}
	if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
		return &wrapperCallbackTarget{ref: b.ref}
	}
	return nil
}

func (f *sourceFile) summarizeWrapperObjectMembers(obj *sitter.Node, env *scope, depth int) ([]wrapperObjectMember, bool) {
	if obj == nil || env == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil, true
	}
	obj = unwrapExpr(obj)
	if kind(obj) != "object" || f.mutated[obj.Id()] {
		return nil, true
	}
	f.remaining -= 8
	var members []wrapperObjectMember
	opaque := false
	for item := range children(obj) {
		if f.remaining < 0 {
			return nil, true
		}
		switch item.Kind() {
		case "spread_element":
			val := unwrapExpr(first(item))
			origin := f.value(val, env).origin
			members = append(members, wrapperObjectMember{spread: true, origin: origin})
			if origin.kind == originNone {
				opaque = true
			}
		case "method_definition":
			name := f.propertyKeyText(item.ChildByFieldName("name"))
			if name == "" || hasToken(item, "get") || hasToken(item, "set") {
				opaque = true
				continue
			}
			target := f.wrapperCallbackTargetFromNode(item, env)
			members = append(members, wrapperObjectMember{key: name, callback: target})
			if target == nil {
				opaque = true
			}
		case "pair":
			name := f.propertyKeyText(item.ChildByFieldName("key"))
			if name == "" {
				opaque = true
				continue
			}
			val := item.ChildByFieldName("value")
			member := wrapperObjectMember{key: name}
			member.callback = f.wrapperCallbackTargetFromNode(val, env)
			if uv := unwrapExpr(val); uv != nil {
				member.origin = f.value(uv, env).origin
			}
			members = append(members, member)
		case "shorthand_property_identifier":
			name := f.text(item)
			if name == "" {
				opaque = true
				continue
			}
			member := wrapperObjectMember{key: name}
			member.callback = f.wrapperCallbackTargetFromNode(item, env)
			member.origin = f.value(item, env).origin
			members = append(members, member)
		default:
			opaque = true
		}
	}
	return members, opaque
}

func (f *sourceFile) summarizeWrapperCallArgSummary(arg *sitter.Node, env *scope, depth int) wrapperCallArgSummary {
	out := wrapperCallArgSummary{}
	if arg == nil || env == nil || f.remaining < 0 {
		out.opaque = true
		return out
	}
	out.origin = f.value(arg, env).origin
	u := unwrapExpr(arg)
	if u == nil {
		return out
	}
	if kind(u) == "object" {
		out.members, out.opaque = f.summarizeWrapperObjectMembers(u, env, depth)
		return out
	}
	if kind(u) == "identifier" || kind(u) == "shorthand_property_identifier" {
		if cv := f.constantValue(u); cv != nil && cv.Id() != u.Id() {
			if cu := unwrapExpr(cv); kind(cu) == "object" && !f.mutated[cu.Id()] {
				out.members, out.opaque = f.summarizeWrapperObjectMembers(cu, env, depth+1)
				if out.origin.kind == originNone && len(out.members) > 0 {
					return out
				}
			}
		}
	}
	out.callback = f.wrapperCallbackTargetFromNode(u, env)
	return out
}

func (f *sourceFile) observeWrapperDataflowCall(call *sitter.Node, env *scope) {
	if call == nil || env == nil || f.remaining < 0 || len(f.wrapperCallEdges) >= 2048 {
		return
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return
	}
	b := f.reference(callee, env)
	if b.mutable {
		return
	}
	var localFnID uint64
	var imported importRef
	switch {
	case b.handler != nil:
		localFnID = f.fnID(b.handler)
	case b.constant != nil && isFunction(unwrapExpr(b.constant)):
		localFnID = f.fnID(unwrapExpr(b.constant))
	case b.ref.file != "" && b.ref.name != "" && b.ref.name != "*":
		imported = b.ref
	default:
		return
	}
	if localFnID == 0 && imported.file == "" {
		return
	}
	argsNode := call.ChildByFieldName("arguments")
	if kind(argsNode) != "arguments" {
		return
	}
	edge := wrapperCallEdge{site: *f.location(call), localFnID: localFnID, imported: imported}
	count := 0
	meaningful := false
	for arg := range children(argsNode) {
		if kind(arg) == "spread_element" || count >= maxWrapperCallArgs {
			return
		}
		f.remaining -= 8
		if f.remaining < 0 {
			return
		}
		summary := f.summarizeWrapperCallArgSummary(arg, env, 0)
		summary.paramIdx = count
		if summary.origin.kind != originNone || len(summary.members) > 0 || summary.callback != nil {
			meaningful = true
		}
		edge.args = append(edge.args, summary)
		count++
	}
	if !meaningful {
		return
	}
	f.remaining -= 24 + len(edge.args)*16
	if f.remaining < 0 {
		return
	}
	f.wrapperCallEdges = append(f.wrapperCallEdges, edge)
}

func (f *sourceFile) summarizeHelperSchema(node *sitter.Node, resolveLocal func(*sitter.Node) *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool)) (*helperArgTemplate, bool) {
	if inner := f.unwrapZodObjectWrapperArg(node); inner != nil {
		inner = resolveLocal(inner)
		if src, ok := resolveParam(inner); ok {
			return &helperArgTemplate{kind: helperTmplSchema, schemaSrc: src}, true
		}
		if se := f.buildSchemaExpr(inner, constTrail{}, 0, false); se != nil {
			return &helperArgTemplate{kind: helperTmplSchema, schemaStatic: se}, true
		}
		return nil, false
	}
	if src, ok := resolveParam(resolveLocal(node)); ok {
		return &helperArgTemplate{kind: helperTmplSchema, schemaSrc: src}, true
	}
	if se := f.buildSchemaExpr(node, constTrail{}, 0, false); se != nil {
		return &helperArgTemplate{kind: helperTmplSchema, schemaStatic: se}, true
	}
	return nil, false
}

func (f *sourceFile) summarizeHelperOutputSchema(node *sitter.Node, resolveLocal func(*sitter.Node) *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool)) *helperArgTemplate {
	if node == nil {
		return nil
	}
	n := resolveLocal(node)
	if n == nil {
		return nil
	}
	if src, ok := resolveParam(n); ok {
		return &helperArgTemplate{kind: helperTmplOutputSchema, schemaSrc: src}
	}
	return &helperArgTemplate{kind: helperTmplOutputSchema, rawOutputSchema: f.captureRawJSONSchema(n)}
}

func (f *sourceFile) summarizeHelperArgTemplate(
	node *sitter.Node,
	resolveLocal func(*sitter.Node) *sitter.Node,
	resolveParam func(*sitter.Node) (wrapperArgSource, bool),
	depth int,
) *helperArgTemplate {
	if node == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	n := resolveLocal(node)
	if n == nil {
		return nil
	}
	if src, ok := resolveParam(n); ok {
		return &helperArgTemplate{kind: helperTmplSource, src: src}
	}
	if lit := f.constString(n); lit != nil {
		return &helperArgTemplate{kind: helperTmplSource, staticStr: lit}
	}
	switch kind(n) {
	case "object":
		if f.mutated[n.Id()] {
			return nil
		}
		fields := make(map[string]*helperArgTemplate)
		for item := range children(n) {
			if item.Kind() == "spread_element" {
				return nil
			}
			var key string
			var value *sitter.Node
			switch item.Kind() {
			case "pair":
				key = f.propertyKeyText(item.ChildByFieldName("key"))
				value = item.ChildByFieldName("value")
			case "shorthand_property_identifier":
				key = f.text(item)
				value = item
			case "method_definition":
				key = f.propertyKeyText(item.ChildByFieldName("name"))
				value = item
			default:
				return nil
			}
			if key == "" || value == nil {
				return nil
			}
			var ft *helperArgTemplate
			switch key {
			case "outputSchema":
				ft = f.summarizeHelperOutputSchema(value, resolveLocal, resolveParam)
			case "inputSchema", "schema", "parameters":
				var ok bool
				ft, ok = f.summarizeHelperSchema(value, resolveLocal, resolveParam)
				if !ok {
					ft = f.summarizeHelperArgTemplate(value, resolveLocal, resolveParam, depth+1)
				}
			default:
				ft = f.summarizeHelperArgTemplate(value, resolveLocal, resolveParam, depth+1)
			}
			if ft == nil {
				return nil
			}
			fields[key] = ft
		}
		if len(fields) == 0 {
			return nil
		}
		return &helperArgTemplate{kind: helperTmplObject, fields: fields}
	case "call_expression":
		if schema, ok := f.summarizeHelperSchema(n, resolveLocal, resolveParam); ok {
			return schema
		}
		return nil
	}
	if isFunction(n) {
		src, pos, ok := f.matchForwardingCallback(n, resolveParam)
		if !ok || src.kind == wrapSrcNone {
			return nil
		}
		return &helperArgTemplate{kind: helperTmplCallback, handlerSrc: src, handlerPos: pos}
	}
	if isHintsOnlyObject(f, n) {
		return &helperArgTemplate{kind: helperTmplAnnotation, ann: f.summarizeAnnotations(n)}
	}
	return nil
}

func (f *sourceFile) buildWrapperHelperTemplates() {
	for _, fn := range f.functionNodes {
		if f.remaining < 0 || fn == nil || f.mutatedFns[fn.Id()] || f.mutated[fn.Id()] {
			continue
		}
		if f.localWrappers[fn.Id()] != nil {
			continue
		}
		var candidate *wrapperPropertyCallNode
		for i := range f.wrapperPropertyCallNodes {
			pc := &f.wrapperPropertyCallNodes[i]
			if pc.owner == nil || pc.owner.Id() != fn.Id() {
				continue
			}
			if pc.kind != propRecvParam || pc.inLoop {
				continue
			}
			if candidate != nil {
				candidate = nil
				break
			}
			candidate = pc
		}
		if candidate == nil {
			continue
		}
		fnID := f.fnID(fn)
		if fnID == 0 || candidate.recvSlot.fnID != fnID {
			continue
		}
		body := fn.ChildByFieldName("body")
		if body == nil {
			continue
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
			continue
		}
		paramNames := make(map[string]bool, len(paramMap)+len(restConfigMap))
		for k := range paramMap {
			paramNames[k] = true
		}
		for k := range restConfigMap {
			paramNames[k] = true
		}
		bad := f.collectMutatedAndShadowedInBody(body, paramNames, candidate.call)
		if f.remaining < 0 {
			return
		}
		for name := range bad {
			delete(paramMap, name)
			delete(restConfigMap, name)
		}
		if len(paramMap) == 0 {
			continue
		}
		localConsts := make(map[string]*sitter.Node)
		if kind(body) == "statement_block" {
			stmts := 0
			for stmt := range children(body) {
				stmts++
				if stmts > maxWrapperBodyStmts {
					return
				}
				if stmt.EndByte() > candidate.call.StartByte() {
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
					if nameNode == nil || valNode == nil || f.mutated[rawVal.Id()] || f.mutated[valNode.Id()] {
						continue
					}
					if nameNode.Kind() != "identifier" {
						continue
					}
					id := f.text(nameNode)
					if bad[id] || paramNames[id] {
						continue
					}
					localConsts[id] = valNode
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
		argsNode := candidate.call.ChildByFieldName("arguments")
		if kind(argsNode) != "arguments" {
			continue
		}
		var argNodes []*sitter.Node
		for arg := range children(argsNode) {
			if kind(arg) == "spread_element" {
				argNodes = nil
				break
			}
			argNodes = append(argNodes, arg)
		}
		if len(argNodes) == 0 {
			continue
		}
		// A wrapper helper forwards its own name parameter into the table method.
		if _, isNameParam := resolveParam(argNodes[0]); !isNameParam {
			continue
		}
		if f.subtreeHasBodyRisk(fn, 0) {
			continue
		}
		var templates []*helperArgTemplate
		ok := true
		for _, arg := range argNodes {
			t := f.summarizeHelperArgTemplate(arg, resolveLocal, resolveParam, 0)
			if t == nil {
				ok = false
				break
			}
			templates = append(templates, t)
		}
		if !ok || f.remaining < 0 {
			continue
		}
		if f.wrapperHelperOwners == nil {
			f.wrapperHelperOwners = make(map[uint64]bool)
		}
		f.wrapperHelperOwners[fnID] = true
		if f.wrapperHelperTemplates == nil {
			f.wrapperHelperTemplates = make(map[uint64]*wrapperHelperTemplate)
		}
		f.wrapperHelperTemplates[fnID] = &wrapperHelperTemplate{
			fnID:     fnID,
			prop:     candidate.prop,
			recvSlot: candidate.recvSlot,
			args:     templates,
		}
	}
}

func (f *sourceFile) stageWrapperDataflow() {
	if f.remaining < 0 {
		return
	}
	f.buildWrapperHelperTemplates()
	for _, lwc := range f.localWrapperCalls {
		if lwc.targetFn == nil || lwc.call == nil {
			continue
		}
		fnID := f.fnID(lwc.targetFn)
		if fnID == 0 || f.wrapperHelperTemplates[fnID] == nil || f.localWrappers[lwc.targetFn.Id()] != nil {
			continue
		}
		entry := wrapperHelperCall{
			site:        *f.location(lwc.call),
			targetFnID:  fnID,
			inLoop:      lwc.inLoop,
			hasSpread:   lwc.hasSpread,
			tooManyArgs: lwc.tooManyArgs,
		}
		if !lwc.inLoop && !lwc.hasSpread && !lwc.tooManyArgs {
			idx := 0
			for arg := range children(lwc.call.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" || idx >= len(lwc.argValues) || f.remaining < 0 {
					break
				}
				entry.args = append(entry.args, f.summarizeWrapperCallArg(arg, lwc.argValues[idx], 2))
				idx++
			}
		}
		f.wrapperHelperCalls = append(f.wrapperHelperCalls, entry)
	}
}

func translateHelperTemplateSource(args []*helperArgTemplate, src wrapperArgSource) (*helperArgTemplate, bool) {
	if src.kind == wrapSrcNone || src.paramIdx < 0 || src.paramIdx >= len(args) {
		return nil, false
	}
	arg := args[src.paramIdx]
	if arg == nil {
		return nil, false
	}
	if src.kind == wrapSrcParam {
		return arg, true
	}
	switch arg.kind {
	case helperTmplObject:
		field, ok := arg.fields[src.field]
		if !ok || field == nil {
			return nil, false
		}
		return field, true
	case helperTmplSource:
		if arg.src.kind == wrapSrcParam {
			return &helperArgTemplate{
				kind: helperTmplSource,
				src:  wrapperArgSource{kind: wrapSrcParamField, paramIdx: arg.src.paramIdx, field: src.field},
			}, true
		}
	}
	return nil, false
}

func templateSource(t *helperArgTemplate) (wrapperArgSource, bool) {
	if t == nil || t.kind != helperTmplSource || t.staticStr != nil || t.src.kind == wrapSrcNone {
		return wrapperArgSource{}, false
	}
	return t.src, true
}

func applyHelperConfigFields(spec *regWrapperSpec, fields map[string]*helperArgTemplate) bool {
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		t := fields[key]
		switch key {
		case "description":
			spec.hasDesc = true
			if t.staticStr != nil {
				s := *t.staticStr
				spec.staticDesc = &s
			} else if src, ok := templateSource(t); ok {
				spec.descSrc = src
			} else {
				return false
			}
		case "title":
			spec.hasTitle = true
			if t.staticStr != nil {
				s := *t.staticStr
				spec.staticTitle = &s
			} else if src, ok := templateSource(t); ok {
				spec.titleSrc = src
			} else {
				return false
			}
		case "inputSchema", "schema", "parameters":
			spec.hasSchema = true
			switch t.kind {
			case helperTmplSchema:
				switch {
				case t.schemaStatic != nil:
					spec.staticSchema = t.schemaStatic
				case t.schemaSrc.kind != wrapSrcNone:
					spec.schemaSrc = t.schemaSrc
				default:
					return false
				}
			case helperTmplSource:
				if src, ok := templateSource(t); ok {
					spec.schemaSrc = src
				} else {
					return false
				}
			default:
				return false
			}
		case "annotations":
			spec.hasAnn = true
			switch t.kind {
			case helperTmplAnnotation:
				spec.staticAnn = t.ann
			default:
				if src, ok := templateSource(t); ok {
					spec.annSrc = src
				} else {
					return false
				}
			}
		case "outputSchema":
			spec.hasOutputSchema = true
			switch t.kind {
			case helperTmplOutputSchema:
				if len(t.rawOutputSchema) > 0 {
					spec.staticOutputSchema = slices.Clone(t.rawOutputSchema)
				} else if t.schemaSrc.kind != wrapSrcNone {
					spec.outputSchemaSrc = t.schemaSrc
				}
			case helperTmplSource:
				if src, ok := templateSource(t); ok {
					spec.outputSchemaSrc = src
				}
			}
		case "_meta", "icons", "execution":
		default:
			return false
		}
	}
	return true
}

func translateWrapperSpec(entry *regWrapperSpec, tmpl *wrapperHelperTemplate) (*regWrapperSpec, bool) {
	if entry == nil || tmpl == nil {
		return nil, false
	}
	out := &regWrapperSpec{
		method:              entry.method,
		handlerPos:          entry.handlerPos,
		configWholeExcluded: slices.Clone(entry.configWholeExcluded),
	}
	if out.handlerPos < 1 {
		out.handlerPos = 1
	}
	if entry.receiverSrc.kind != wrapSrcNone {
		t, ok := translateHelperTemplateSource(tmpl.args, entry.receiverSrc)
		if !ok {
			return nil, false
		}
		src, ok := templateSource(t)
		if !ok {
			return nil, false
		}
		out.receiverSrc = src
		out.receiverFallback = entry.receiverFallback
	} else {
		out.receiverConcrete = entry.receiverConcrete
		out.receiverOrigin = entry.receiverOrigin
		out.receiverOriginFile = entry.receiverOriginFile
		out.receiverFallback = entry.receiverFallback
	}
	nameT, ok := translateHelperTemplateSource(tmpl.args, entry.nameSrc)
	if !ok {
		return nil, false
	}
	nameSrc, ok := templateSource(nameT)
	if !ok {
		return nil, false
	}
	out.nameSrc = nameSrc

	applyText := func(has bool, src wrapperArgSource, staticVal *string, defaultVal *string, outHas *bool, outSrc *wrapperArgSource, outStatic **string, outDefault **string) bool {
		if !has {
			return true
		}
		*outHas = true
		if src.kind == wrapSrcNone {
			*outStatic = staticVal
			*outDefault = defaultVal
			return true
		}
		t, ok := translateHelperTemplateSource(tmpl.args, src)
		if !ok {
			return false
		}
		if t.staticStr != nil {
			s := *t.staticStr
			*outStatic = &s
			return true
		}
		tSrc, ok := templateSource(t)
		if !ok {
			return false
		}
		*outSrc = tSrc
		if defaultVal != nil {
			s := *defaultVal
			*outDefault = &s
		}
		return true
	}
	if entry.configWholeSrc.kind != wrapSrcNone {
		t, ok := translateHelperTemplateSource(tmpl.args, entry.configWholeSrc)
		if !ok {
			return nil, false
		}
		switch t.kind {
		case helperTmplSource:
			src, ok := templateSource(t)
			if !ok {
				return nil, false
			}
			out.configWholeSrc = src
		case helperTmplObject:
			if !applyHelperConfigFields(out, t.fields) {
				return nil, false
			}
		default:
			if !applyHelperConfigFields(out, map[string]*helperArgTemplate{"inputSchema": t}) {
				return nil, false
			}
		}
	} else {
		if !applyText(entry.hasDesc, entry.descSrc, entry.staticDesc, entry.descDefault, &out.hasDesc, &out.descSrc, &out.staticDesc, &out.descDefault) {
			return nil, false
		}
		if !applyText(entry.hasTitle, entry.titleSrc, entry.staticTitle, entry.titleDefault, &out.hasTitle, &out.titleSrc, &out.staticTitle, &out.titleDefault) {
			return nil, false
		}
		if entry.hasSchema {
			out.hasSchema = true
			if entry.schemaSrc.kind != wrapSrcNone {
				t, ok := translateHelperTemplateSource(tmpl.args, entry.schemaSrc)
				if !ok {
					return nil, false
				}
				switch t.kind {
				case helperTmplSchema:
					switch {
					case t.schemaStatic != nil:
						out.staticSchema = t.schemaStatic
					case t.schemaSrc.kind != wrapSrcNone:
						out.schemaSrc = t.schemaSrc
					default:
						return nil, false
					}
				case helperTmplSource:
					src, ok := templateSource(t)
					if !ok {
						return nil, false
					}
					out.schemaSrc = src
				default:
					return nil, false
				}
			} else {
				out.staticSchema = entry.staticSchema
			}
		}
		if entry.hasAnn {
			out.hasAnn = true
			if entry.annSrc.kind != wrapSrcNone {
				t, ok := translateHelperTemplateSource(tmpl.args, entry.annSrc)
				if !ok {
					return nil, false
				}
				switch t.kind {
				case helperTmplAnnotation:
					out.staticAnn = t.ann
				case helperTmplSource:
					src, ok := templateSource(t)
					if !ok {
						return nil, false
					}
					out.annSrc = src
				default:
					return nil, false
				}
			} else {
				out.staticAnn = entry.staticAnn
			}
		}
	}
	if entry.hasOutputSchema {
		out.hasOutputSchema = true
		if entry.outputSchemaSrc.kind != wrapSrcNone {
			t, ok := translateHelperTemplateSource(tmpl.args, entry.outputSchemaSrc)
			if !ok {
				return nil, false
			}
			switch t.kind {
			case helperTmplOutputSchema:
				if len(t.rawOutputSchema) > 0 {
					out.staticOutputSchema = slices.Clone(t.rawOutputSchema)
				} else if t.schemaSrc.kind != wrapSrcNone {
					out.outputSchemaSrc = t.schemaSrc
				}
			case helperTmplSource:
				src, ok := templateSource(t)
				if !ok {
					return nil, false
				}
				out.outputSchemaSrc = src
			}
		} else if len(entry.staticOutputSchema) > 0 {
			out.staticOutputSchema = slices.Clone(entry.staticOutputSchema)
		}
	}
	if entry.handlerSrc.kind == wrapSrcNone {
		return nil, false
	}
	handlerT, ok := translateHelperTemplateSource(tmpl.args, entry.handlerSrc)
	if !ok {
		return nil, false
	}
	switch handlerT.kind {
	case helperTmplSource:
		src, ok := templateSource(handlerT)
		if !ok {
			return nil, false
		}
		out.handlerSrc = src
		out.handlerPos = entry.handlerPos
	case helperTmplCallback:
		if handlerT.handlerSrc.kind == wrapSrcNone {
			return nil, false
		}
		out.handlerSrc = handlerT.handlerSrc
		if handlerT.handlerPos > 0 {
			out.handlerPos = handlerT.handlerPos
		} else {
			out.handlerPos = entry.handlerPos
		}
	default:
		return nil, false
	}
	if entry.method == "tool" {
		for _, mid := range entry.toolMidArgs {
			switch mid.kind {
			case wrapMidParam:
				t, ok := translateHelperTemplateSource(tmpl.args, mid.src)
				if !ok {
					return nil, false
				}
				if t.staticStr != nil {
					out.toolMidArgs = append(out.toolMidArgs, wrapperMidArg{kind: wrapMidStaticString, staticStr: *t.staticStr})
				} else if src, ok := templateSource(t); ok {
					out.toolMidArgs = append(out.toolMidArgs, wrapperMidArg{kind: wrapMidParam, src: src})
				} else if t.kind == helperTmplSchema && t.schemaStatic != nil {
					out.toolMidArgs = append(out.toolMidArgs, wrapperMidArg{kind: wrapMidStaticSchema, schema: t.schemaStatic})
				} else {
					return nil, false
				}
			case wrapMidStaticString:
				out.toolMidArgs = append(out.toolMidArgs, mid)
			case wrapMidStaticSchema:
				out.toolMidArgs = append(out.toolMidArgs, mid)
			case wrapMidStaticAnn:
				out.toolMidArgs = append(out.toolMidArgs, mid)
			}
		}
	}
	return out, true
}

type wrapperSlotKey = propParamSlot

type wrapperSlotTable struct {
	table *wrapperTable
	file  string
	fnID  uint64
	depth int
}

type wrapperSlotCallback struct {
	target wrapperCallbackTarget
	depth  int
}

type wrapperSlotState struct {
	tables    []wrapperSlotTable
	callbacks map[string]wrapperSlotCallback
}

func newWrapperSlotState() *wrapperSlotState {
	return &wrapperSlotState{callbacks: make(map[string]wrapperSlotCallback)}
}

func (s *wrapperSlotState) addTable(entry wrapperSlotTable, cap int) bool {
	if entry.depth > maxPropDepth || entry.table == nil {
		return false
	}
	for i := range s.tables {
		if s.tables[i].file == entry.file && s.tables[i].table == entry.table {
			changed := false
			if s.tables[i].fnID == 0 && entry.fnID != 0 {
				s.tables[i].fnID = entry.fnID
				changed = true
			}
			if entry.depth < s.tables[i].depth {
				s.tables[i].depth = entry.depth
				changed = true
			}
			return changed
		}
	}
	if len(s.tables) >= cap {
		return false
	}
	s.tables = append(s.tables, entry)
	return true
}

func (s *wrapperSlotState) addCallback(prop string, target wrapperCallbackTarget, depth int, cap int) bool {
	if prop == "" || depth > maxPropDepth || (target.fnID == 0 && target.ref.file == "") {
		return false
	}
	if prev, ok := s.callbacks[prop]; ok {
		if prev.target == target {
			if depth < prev.depth {
				s.callbacks[prop] = wrapperSlotCallback{target: target, depth: depth}
				return true
			}
			return false
		}
		if prev.target.fnID == 0 && prev.target.ref.file == "" {
			return false
		}
		// Conflicting callback definitions for one property fail closed.
		s.callbacks[prop] = wrapperSlotCallback{target: wrapperCallbackTarget{}, depth: depth}
		return true
	}
	if len(s.callbacks) >= cap {
		return false
	}
	s.callbacks[prop] = wrapperSlotCallback{target: target, depth: depth}
	return true
}

func (b *moduleSummary) wrapperGap(site model.Location, reason string) {
	b.remaining -= 64 + len(site.Path)
	b.result.UnresolvedRegistrations = append(b.result.UnresolvedRegistrations, model.UnresolvedRegistration{
		Path: site.Path, Line: site.StartLine, Reason: reason,
	})
}

func resolveCallbackTargetFn(index moduleIndex, mod *moduleSummary, target wrapperCallbackTarget, budget *int) (string, uint64, bool) {
	if target.fnID != 0 {
		file := target.file
		if file == "" {
			file = mod.path
		}
		if tmod := index[file]; tmod != nil {
			return file, target.fnID, true
		}
		return "", 0, false
	}
	if target.ref.file != "" && target.ref.name != "" && target.ref.name != "*" {
		tmod, exp := resolveServerExport(index, target.ref, budget)
		if tmod == nil {
			return "", 0, false
		}
		fnID := exp.fnID
		if fnID == 0 && exp.origin.kind == originFactoryCall {
			if exp.origin.localFnID != 0 {
				return tmod.path, exp.origin.localFnID, true
			}
			if exp.origin.ref.file != "" {
				return resolveCallbackTargetFn(index, tmod, wrapperCallbackTarget{ref: exp.origin.ref}, budget)
			}
		}
		if fnID == 0 {
			return "", 0, false
		}
		return tmod.path, fnID, true
	}
	return "", 0, false
}

// propagateWrapperTables resolves wrapper-table provenance across typed
// parameters, helper call arguments, options-object callbacks, local helper
// composition, and static-array loops.
func propagateWrapperTables(files []string, index moduleIndex, hasSDK bool, called map[wrapperKey]bool) {
	if len(files) == 0 {
		return
	}
	sortedFiles := slices.Clone(files)
	slices.Sort(sortedFiles)
	slots := make(map[wrapperSlotKey]*wrapperSlotState)
	getSlot := func(key wrapperSlotKey) *wrapperSlotState {
		st := slots[key]
		if st == nil {
			st = newWrapperSlotState()
			slots[key] = st
		}
		return st
	}
	lookupSlotTables := func(key wrapperSlotKey) []wrapperSlotTable {
		var out []wrapperSlotTable
		if st := slots[key]; st != nil {
			out = append(out, st.tables...)
		}
		if key.prop == "*" {
			whole := wrapperSlotKey{file: key.file, fnID: key.fnID, paramIdx: key.paramIdx}
			if st := slots[whole]; st != nil {
				out = append(out, st.tables...)
			}
		}
		return out
	}
	lookupSlotCallbacks := func(key wrapperSlotKey) map[string]wrapperSlotCallback {
		out := make(map[string]wrapperSlotCallback)
		if key.prop == "*" {
			whole := wrapperSlotKey{file: key.file, fnID: key.fnID, paramIdx: key.paramIdx}
			if st := slots[whole]; st != nil {
				for _, k := range slices.Sorted(maps.Keys(st.callbacks)) {
					out[k] = st.callbacks[k]
				}
			}
		}
		if st := slots[key]; st != nil {
			for _, k := range slices.Sorted(maps.Keys(st.callbacks)) {
				v := st.callbacks[k]
				if prev, ok := out[k]; ok && prev.target != v.target && (v.target.fnID != 0 || v.target.ref.file != "") {
					out[k] = wrapperSlotCallback{target: wrapperCallbackTarget{}, depth: v.depth}
				} else {
					out[k] = v
				}
			}
		}
		return out
	}

	resolveOriginTables := func(mod *moduleSummary, origin serverOrigin) []wrapperSlotTable {
		virtualDepth := 0
		switch origin.kind {
		case originFactoryCall:
			if origin.localFnID != 0 {
				if table := mod.wrapperTables[origin.localFnID]; table != nil && len(table.ops) > 0 {
					return []wrapperSlotTable{{file: mod.path, fnID: origin.localFnID, table: table, depth: virtualDepth}}
				}
			}
			if origin.ref.file != "" {
				if tmod, table, ok := resolveWrapperTableExport(index, origin.ref, nil, &mod.remaining); ok {
					return []wrapperSlotTable{{file: tmod.path, table: table, depth: virtualDepth}}
				}
			}
		case originImport:
			if origin.ref.file != "" {
				if tmod, table, ok := resolveWrapperTableExport(index, origin.ref, nil, &mod.remaining); ok {
					return []wrapperSlotTable{{file: tmod.path, table: table, depth: virtualDepth}}
				}
			}
		case originParam, originParamProp:
			key := wrapperSlotKey{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx, prop: origin.prop}
			return lookupSlotTables(key)
		}
		return nil
	}

	resolveOriginCallbacks := func(mod *moduleSummary, origin serverOrigin) map[string]wrapperSlotCallback {
		switch origin.kind {
		case originParam, originParamProp:
			key := wrapperSlotKey{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx, prop: origin.prop}
			return lookupSlotCallbacks(key)
		}
		return nil
	}

	tableCache := make(map[wrapperTableCacheKey]map[string]wrapperTableEntry)
	cacheFailed := make(map[wrapperTableCacheKey]bool)

	// Seed typed parameter associations.
	for _, file := range sortedFiles {
		mod := index[file]
		if mod == nil || len(mod.typedWrapperTables) == 0 {
			continue
		}
		refs := slices.Clone(mod.wrapperParamTypeRefs)
		slices.SortFunc(refs, func(a, b wrapperParamTypeRef) int {
			if c := cmp.Compare(a.slot.fnID, b.slot.fnID); c != 0 {
				return c
			}
			return cmp.Compare(a.slot.paramIdx, b.slot.paramIdx)
		})
		for _, pref := range refs {
			if mod.remaining < 0 {
				break
			}
			key, ok := resolveWrapperTypeRefKey(index, mod.path, pref.ref, &mod.remaining)
			if !ok {
				continue
			}
			entry := mod.typedWrapperTables[key]
			if entry == nil || entry.conflict || entry.table == nil {
				continue
			}
			tbl := entry.table
			st := getSlot(pref.slot)
			st.addTable(wrapperSlotTable{file: entry.file, fnID: entry.fnID, table: tbl, depth: 0}, maxWrapperTableBindings)
		}
	}

	evalEntries := func(mod *moduleSummary, st wrapperSlotTable) (map[string]wrapperTableEntry, bool) {
		cacheKey := wrapperTableCacheKey{file: st.file, table: st.table}
		if cacheFailed[cacheKey] {
			return nil, false
		}
		if entries, ok := tableCache[cacheKey]; ok {
			return entries, true
		}
		tmod := index[st.file]
		if tmod == nil || st.table == nil {
			cacheFailed[cacheKey] = true
			return nil, false
		}
		entries, ok := evalWrapperTable(index, tmod, st.table, nil, 0, &mod.remaining)
		if !ok || len(entries) == 0 {
			cacheFailed[cacheKey] = true
			return nil, false
		}
		tableCache[cacheKey] = entries
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			e := entries[name]
			if e.fnID != 0 && e.file != "" {
				called[wrapperKey{file: e.file, fnID: e.fnID}] = true
				if emod := index[e.file]; emod != nil && emod.calledLocalWrappers != nil {
					emod.calledLocalWrappers[e.fnID] = true
				}
			}
		}
		return entries, true
	}

	processedCandidates := make(map[candidateHandle]bool)
	callbackHandled := make(map[model.Location]bool)

	for round := 0; round < maxWrapperPropagationRounds; round++ {
		changed := false
		// Propagate through direct calls and options/object forwarding.
		for _, file := range sortedFiles {
			mod := index[file]
			if mod == nil || len(mod.wrapperCallEdges) == 0 {
				continue
			}
			edges := slices.Clone(mod.wrapperCallEdges)
			slices.SortStableFunc(edges, func(a, b wrapperCallEdge) int {
				if a.site.StartLine != b.site.StartLine {
					return cmp.Compare(a.site.StartLine, b.site.StartLine)
				}
				if a.site.StartColumn != b.site.StartColumn {
					return cmp.Compare(a.site.StartColumn, b.site.StartColumn)
				}
				if a.localFnID != b.localFnID {
					return cmp.Compare(a.localFnID, b.localFnID)
				}
				return cmpImportRef(a.imported, b.imported)
			})
			for _, edge := range edges {
				if mod.remaining < 0 {
					break
				}
				targetFile, targetFnID := mod.path, edge.localFnID
				if edge.imported.file != "" {
					tmod, exp := resolveServerExport(index, edge.imported, &mod.remaining)
					if tmod == nil || exp.fnID == 0 {
						continue
					}
					targetFile, targetFnID = tmod.path, exp.fnID
				}
				if targetFile == "" || targetFnID == 0 {
					continue
				}
				targetMod := index[targetFile]
				if targetMod == nil {
					continue
				}
				for _, arg := range edge.args {
					if mod.remaining < 0 {
						break
					}
					targetKey := wrapperSlotKey{file: targetFile, fnID: targetFnID, paramIdx: arg.paramIdx}
					for _, tbl := range resolveOriginTables(mod, arg.origin) {
						st := getSlot(targetKey)
						if st.addTable(wrapperSlotTable{file: tbl.file, fnID: tbl.fnID, table: tbl.table, depth: tbl.depth + 1}, maxWrapperTableBindings) {
							changed = true
						}
					}
					if originCallbacks := resolveOriginCallbacks(mod, arg.origin); len(originCallbacks) > 0 {
						st := getSlot(targetKey)
						for _, key := range slices.Sorted(maps.Keys(originCallbacks)) {
							cbv := originCallbacks[key]
							if st.addCallback(key, cbv.target, cbv.depth+1, maxWrapperTableBindings) {
								changed = true
							}
						}
					}
					if len(arg.members) > 0 {
						cb := make(map[string]wrapperSlotCallback)
						originCB := resolveOriginCallbacks(mod, arg.origin)
						for _, key := range slices.Sorted(maps.Keys(originCB)) {
							v := originCB[key]
							cb[key] = wrapperSlotCallback{target: v.target, depth: v.depth + 1}
						}
						for _, member := range arg.members {
							if member.spread {
								if member.origin.kind == originNone {
									clear(cb)
									continue
								}
								spreadCB := resolveOriginCallbacks(mod, member.origin)
								for _, key := range slices.Sorted(maps.Keys(spreadCB)) {
									v := spreadCB[key]
									if prev, ok := cb[key]; ok && prev.target != v.target {
										cb[key] = wrapperSlotCallback{target: wrapperCallbackTarget{}, depth: v.depth + 1}
									} else {
										cb[key] = wrapperSlotCallback{target: v.target, depth: v.depth + 1}
									}
								}
								continue
							}
							if member.key == "" {
								continue
							}
							if member.callback != nil {
								cb[member.key] = wrapperSlotCallback{target: *member.callback, depth: 0}
								continue
							}
							// Table-valued object properties propagate to field slots.
							if len(resolveOriginTables(mod, member.origin)) > 0 {
								fieldKey := wrapperSlotKey{file: targetFile, fnID: targetFnID, paramIdx: arg.paramIdx, prop: member.key}
								for _, tbl := range resolveOriginTables(mod, member.origin) {
									st := getSlot(fieldKey)
									if st.addTable(wrapperSlotTable{file: tbl.file, fnID: tbl.fnID, table: tbl.table, depth: tbl.depth + 1}, maxWrapperTableBindings) {
										changed = true
									}
								}
							}
							delete(cb, member.key)
						}
						if len(cb) > 0 {
							st := getSlot(targetKey)
							for _, key := range slices.Sorted(maps.Keys(cb)) {
								v := cb[key]
								if v.depth > maxPropDepth {
									continue
								}
								if st.addCallback(key, v.target, v.depth, maxWrapperTableBindings) {
									changed = true
								}
							}
						}
					}
					if arg.callback != nil {
						// A direct function argument is only meaningful for
						// callback-taking helpers; ignore for table provenance.
						continue
					}
				}
			}
		}

		// Process wrapper-property candidates and options callback invocations.
		for _, file := range sortedFiles {
			mod := index[file]
			if mod == nil || len(mod.wrapperPropertyCalls) == 0 {
				continue
			}
			for i := range mod.wrapperPropertyCalls {
				if mod.remaining < 0 {
					break
				}
				pc := &mod.wrapperPropertyCalls[i]
				if pc.kind != propRecvParam {
					continue
				}
				if pc.ownerFnID != 0 && mod.wrapperHelperOwners[pc.ownerFnID] {
					continue
				}
				slotKey := pc.recvSlot
				if slotKey.file == "" {
					slotKey.file = mod.path
				}
				tables := lookupSlotTables(slotKey)
				if len(tables) > 0 {
					for _, tbl := range tables {
						if mod.remaining < 0 {
							break
						}
						entries, ok := evalEntries(mod, tbl)
						if !ok {
							continue
						}
						entry, ok := entries[pc.prop]
						if !ok || entry.spec == nil {
							continue
						}
						spec := entry.spec
						handle := candidateHandle{site: pc.site, file: tbl.file, table: tbl.table, prop: pc.prop}
						if processedCandidates[handle] {
							continue
						}
						mod.removeDeferredAtSite(pc.site)
						mod.removeUnresolvedReceiverGapAt(pc.site)
						if pc.inLoop {
							concrete, origin, originFile, fallbackGap, recvOK := resolveWrapperReceiver(mod, pc.site, spec, pc.args, true, entry.file, hasSDK)
							if !recvOK {
								processedCandidates[handle] = true
								changed = true
								continue
							}
							var mergedLoopSpec loopRegSpec
							mergeOK := false
							if pc.loopSpec != nil && pc.loopList != nil {
								mergedLoopSpec, mergeOK = mergeWrapperLoopSpec(pc.loopSpec, spec)
							}
							if concrete {
								if mergeOK {
									foundLoop := false
									for _, existing := range mod.pendingLoops {
										if sameCallSite(existing.site, pc.site) {
											foundLoop = true
											break
										}
									}
									if !foundLoop {
										mod.pendingLoops = append(mod.pendingLoops, pendingLoopReg{
											site:     pc.site,
											listExpr: pc.loopList,
											spec:     mergedLoopSpec,
										})
									}
								} else {
									mod.wrapperGap(pc.site, "loop_registration")
								}
							} else {
								var st stagedModule
								if mergeOK {
									st = stagedModule{
										pendingLoops: []pendingLoopReg{{
											site:     pc.site,
											listExpr: pc.loopList,
											spec:     mergedLoopSpec,
										}},
									}
								} else {
									st = stagedModule{
										unresolvedRegistrations: []model.UnresolvedRegistration{{
											Path: pc.site.Path, Line: pc.site.StartLine, Reason: "loop_registration",
										}},
									}
								}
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
							processedCandidates[handle] = true
							changed = true
							continue
						}
						materializeResolvedWrapperCall(mod, index, pc.site, spec, pc.args, pc.hasSpread, pc.tooManyArgs, pc.inLoop, entry.file, hasSDK)
						processedCandidates[handle] = true
						changed = true
					}
					continue
				}
				// Options-object callback invocation: options.register(context).
				callbacks := lookupSlotCallbacks(slotKey)
				if len(callbacks) == 0 {
					continue
				}
				cb, ok := callbacks[pc.prop]
				if !ok {
					continue
				}
				if cb.target.fnID == 0 && cb.target.ref.file == "" {
					// Conflicting callback definitions: fail closed.
					mod.removeDeferredAtSite(pc.site)
					callbackHandled[pc.site] = true
					continue
				}
				targetFile, targetFnID, ok := resolveCallbackTargetFn(index, mod, cb.target, &mod.remaining)
				if !ok {
					continue
				}
				for argIdx, arg := range pc.args {
					if mod.remaining < 0 || arg == nil {
						break
					}
					for _, tbl := range resolveOriginTables(mod, arg.origin) {
						dest := getSlot(wrapperSlotKey{file: targetFile, fnID: targetFnID, paramIdx: argIdx})
						if dest.addTable(wrapperSlotTable{file: tbl.file, fnID: tbl.fnID, table: tbl.table, depth: tbl.depth + 1}, maxWrapperTableBindings) {
							changed = true
						}
					}
					if arg.isObjectLit {
						for _, fkey := range slices.Sorted(maps.Keys(arg.fields)) {
							field := arg.fields[fkey]
							if field == nil {
								continue
							}
							for _, tbl := range resolveOriginTables(mod, field.origin) {
								dest := getSlot(wrapperSlotKey{file: targetFile, fnID: targetFnID, paramIdx: argIdx, prop: fkey})
								if dest.addTable(wrapperSlotTable{file: tbl.file, fnID: tbl.fnID, table: tbl.table, depth: tbl.depth + 1}, maxWrapperTableBindings) {
									changed = true
								}
							}
						}
					}
				}
				mod.removeDeferredAtSite(pc.site)
				mod.removeUnresolvedReceiverGapAt(pc.site)
				if !callbackHandled[pc.site] {
					callbackHandled[pc.site] = true
					changed = true
				}
			}
		}

		// Compose and materialize local wrapper helpers once their table method resolves.
		for _, file := range sortedFiles {
			mod := index[file]
			if mod == nil || len(mod.wrapperHelperTemplates) == 0 {
				continue
			}
			if mod.wrapperHelperSpecs == nil {
				mod.wrapperHelperSpecs = make(map[uint64]*regWrapperSpec)
			}
			for _, fnID := range slices.Sorted(maps.Keys(mod.wrapperHelperTemplates)) {
				if mod.remaining < 0 {
					break
				}
				tmpl := mod.wrapperHelperTemplates[fnID]
				if tmpl == nil || mod.wrapperHelperSpecs[fnID] != nil {
					continue
				}
				tables := lookupSlotTables(tmpl.recvSlot)
				for _, tbl := range tables {
					entries, ok := evalEntries(mod, tbl)
					if !ok {
						continue
					}
					entry, ok := entries[tmpl.prop]
					if !ok || entry.spec == nil {
						continue
					}
					spec, ok := translateWrapperSpec(entry.spec, tmpl)
					if !ok {
						continue
					}
					mod.wrapperHelperSpecs[fnID] = spec
					changed = true
					mod.remaining -= 64
					if mod.remaining < 0 {
						break
					}
					for _, hc := range mod.wrapperHelperCalls {
						if hc.targetFnID != fnID {
							continue
						}
						if hc.inLoop {
							mod.wrapperGap(hc.site, "loop_registration")
							continue
						}
						materializeResolvedWrapperCall(mod, index, hc.site, spec, hc.args, hc.hasSpread, hc.tooManyArgs, false, entry.file, hasSDK)
						mod.materializedTools = true
					}
					break
				}
			}
		}
		if !changed {
			break
		}
	}
}

type wrapperTableCacheKey struct {
	file  string
	table *wrapperTable
}

type candidateHandle struct {
	site  model.Location
	file  string
	table *wrapperTable
	prop  string
}

func resolveWrapperReceiver(
	mod *moduleSummary,
	site model.Location,
	spec *regWrapperSpec,
	args []*wrapperCallArg,
	inLoop bool,
	entryFile string,
	hasSDK bool,
) (concrete bool, origin serverOrigin, originFile, fallbackGap string, ok bool) {
	if spec == nil {
		return false, serverOrigin{}, "", "", false
	}
	concrete = spec.receiverConcrete
	originFile = spec.receiverOriginFile
	if originFile == "" {
		originFile = entryFile
	}
	fallbackGap = spec.receiverFallback
	if !hasSDK && fallbackGap == "unresolved_server_receiver" {
		fallbackGap = ""
	}
	if spec.receiverSrc.kind != wrapSrcNone {
		concrete = false
		originFile = ""
		arg, _ := resolveImportedWrapperArg(args, spec.receiverSrc)
		if arg != nil {
			if arg.role == server {
				concrete = true
			} else if arg.origin.kind != originNone {
				origin = arg.origin
			}
		}
		if !concrete && origin.kind == originNone {
			if hasSDK && !inLoop {
				mod.wrapperGap(site, "unresolved_server_receiver")
			}
			return false, serverOrigin{}, "", "", false
		}
	} else if !concrete {
		origin = spec.receiverOrigin
	}
	return concrete, origin, originFile, fallbackGap, true
}

func materializeResolvedWrapperCall(
	mod *moduleSummary,
	index moduleIndex,
	site model.Location,
	spec *regWrapperSpec,
	args []*wrapperCallArg,
	hasSpread bool,
	tooManyArgs bool,
	inLoop bool,
	entryFile string,
	hasSDK bool,
) {
	concrete, origin, originFile, fallbackGap, ok := resolveWrapperReceiver(mod, site, spec, args, inLoop, entryFile, hasSDK)
	if !ok {
		return
	}
	iwc := importedWrapperCall{
		site:        site,
		inLoop:      inLoop,
		hasSpread:   hasSpread,
		tooManyArgs: tooManyArgs,
		args:        args,
	}
	if concrete {
		mod.materializeImportedWrapperCall(iwc, spec)
		mod.materializedTools = true
		return
	}
	st := mod.stageImportedWrapperCall(iwc, spec)
	mod.remaining -= 64
	if mod.remaining < 0 {
		return
	}
	mod.deferredRegs = append(mod.deferredRegs, deferredRegistration{
		regOrder:     len(mod.deferredRegs),
		origin:       origin,
		originFile:   originFile,
		expectedRole: server,
		fallbackGap:  fallbackGap,
		site:         site,
		staged:       st,
	})
}
