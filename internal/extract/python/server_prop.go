package python

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const maxPropDepth = 4

type serverInstanceKey struct {
	file string
	id   uint64
}

func cmpInstanceKey(a, b serverInstanceKey) int {
	if a.file != b.file {
		return cmp.Compare(a.file, b.file)
	}
	return cmp.Compare(a.id, b.id)
}

type constExprKind uint8

const (
	constExprString constExprKind = iota
	constExprMap
	constExprImport
	constExprMember
	constExprEnumVal
)

type constExpr struct {
	kind        constExprKind
	str         string
	fields      map[string]*constExpr
	isDataclass bool
	inner       *constExpr
	ref         symbol
	base        *constExpr
	member      string
}

type pendingBranch struct {
	expr     *constExpr
	location *model.Location
	body     bodySummary
}

type pendingResourceBranch struct {
	expr     *constExpr
	prefix   bool
	location *model.Location
}

type serverOriginKind uint8

const (
	originNone serverOriginKind = iota
	originConcrete
	originImport
	originFactoryCall
	originParam
	originParamProp
	originClassField
)

type serverOrigin struct {
	kind      serverOriginKind
	role      serverKind
	instance  serverInstanceKey
	ref       symbol
	localFnID uint64
	fnID      uint64
	paramIdx  int
	prop      string
	classID   uint64
	field     string
	wrapper   *fastWrapperClass
}

type callArgOrigin struct {
	paramIdx int
	keyword  string
	prop     string
	origin   serverOrigin
}

type forwardServerCall struct {
	fnName string
	edge   serverCallEdge
}
type serverCallEdge struct {
	localFnID  uint64
	localClsID uint64
	imported   symbol
	args       []callArgOrigin
}

type moduleCallEdge struct {
	list *moduleListExpr
	edge serverCallEdge
}

type fieldAssignEdge struct {
	classID uint64
	field   string
	origin  serverOrigin
}

type serverMountEdge struct {
	parentOrigin serverOrigin
	childOrigin  serverOrigin
	namespace    *constExpr
	hasNamespace bool
	location     model.Location
}

type propParamSlot struct {
	file     string
	fnID     uint64
	paramIdx int
	prop     string
}

type propFieldSlot struct {
	file    string
	classID uint64
	field   string
}

type propResolvedServer struct {
	role     serverKind
	instance serverInstanceKey
	depth    int
	wrapper  *fastWrapperClass
}

type propQueueItem struct {
	isField bool
	param   propParamSlot
	field   propFieldSlot
	val     propResolvedServer
}

type deferredToolReg struct {
	origin        serverOrigin
	fallbackGap   string
	site          model.Location
	reg           registration
	handlerBodyID uintptr
}

type deferredWrapperTool struct {
	origin        serverOrigin
	method        string
	site          model.Location
	reg           registration
	handlerBodyID uintptr
}

type deferredResourceReg struct {
	origin serverOrigin
	reg    resourceRegistration
}

type provisionalLowSummary struct {
	key                     serverInstanceKey
	origin                  serverOrigin
	dispatch                *dispatchSummary
	resourceDispatch        *resourceDispatch
	promptDispatch          *promptDispatch
	tools                   []registration
	listedImports           []listedImport
	listedExprs             []listedExprImport
	listedFunctions         []listedFunctionImport
	listedFunctionResources []listedFunctionResourceImport
	pendingReadResources    []pendingReadResource
	resources               []resourceRegistration
	registrations           []model.UnresolvedRegistration
}

func (f *sourceFile) instanceKey(ptr uintptr) serverInstanceKey {
	if ptr == 0 {
		return serverInstanceKey{}
	}
	if f.instanceIDs == nil {
		f.instanceIDs = make(map[uintptr]uint64)
	}
	if id, ok := f.instanceIDs[ptr]; ok {
		return serverInstanceKey{file: f.path, id: id}
	}
	f.nextInstanceID++
	f.instanceIDs[ptr] = f.nextInstanceID
	return serverInstanceKey{file: f.path, id: f.nextInstanceID}
}

func (f *sourceFile) newProvisionalKey() serverInstanceKey {
	f.nextProvisionalID++
	return serverInstanceKey{file: f.path + "#prov", id: f.nextProvisionalID}
}

func (f *sourceFile) fnID(n *sitter.Node) uint64 {
	if n == nil {
		return 0
	}
	if f.fnIDs == nil {
		f.fnIDs = make(map[uintptr]uint64)
	}
	if id, ok := f.fnIDs[n.Id()]; ok {
		return id
	}
	f.nextFnID++
	f.fnIDs[n.Id()] = f.nextFnID
	return f.nextFnID
}

func (f *sourceFile) classID(n *sitter.Node) uint64 {
	if n == nil {
		return 0
	}
	if f.classIDs == nil {
		f.classIDs = make(map[uintptr]uint64)
	}
	if id, ok := f.classIDs[n.Id()]; ok {
		return id
	}
	f.nextClassID++
	f.classIDs[n.Id()] = f.nextClassID
	return f.nextClassID
}

func (f *sourceFile) rootIdentifier(n *sitter.Node) string {
	for depth := 0; depth < maxDepth && n != nil; depth++ {
		switch n.Kind() {
		case "identifier":
			return f.text(n)
		case "subscript":
			n = n.ChildByFieldName("value")
		case "attribute":
			n = n.ChildByFieldName("object")
		case "parenthesized_expression":
			n = firstChild(n)
		default:
			return ""
		}
	}
	return ""
}

func (f *sourceFile) isEnumClass(n *sitter.Node, env *scope) bool {
	for base := range children(n.ChildByFieldName("superclasses")) {
		sym := env.resolve(f.text(base))
		if sym == "enum.Enum" || sym == "enum.StrEnum" {
			return true
		}
	}
	return false
}

func (f *sourceFile) isDataclass(n *sitter.Node, env *scope) bool {
	parent := n.Parent()
	if parent == nil || parent.Kind() != "decorated_definition" {
		return false
	}
	for dec := range children(parent) {
		if dec.Kind() != "decorator" {
			continue
		}
		expr := firstChild(dec)
		if expr != nil && expr.Kind() == "call" {
			expr = expr.ChildByFieldName("function")
		}
		if expr != nil && env.resolve(f.text(expr)) == "dataclasses.dataclass" {
			return true
		}
	}
	return false
}

func (f *sourceFile) buildClassConstExpr(classNode *sitter.Node, env *scope, isEnum, isDataclass bool) *constExpr {
	body := classNode.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	fields := make(map[string]*constExpr)
	for stmt := range children(body) {
		if stmt.Kind() != "expression_statement" {
			continue
		}
		assign := firstChild(stmt)
		if assign == nil || assign.Kind() != "assignment" {
			continue
		}
		left, right := assign.ChildByFieldName("left"), assign.ChildByFieldName("right")
		if left == nil || left.Kind() != "identifier" || right == nil {
			continue
		}
		attrName := f.text(left)
		valExpr := f.buildConstExprDepth(right, env, 0)
		if valExpr == nil {
			continue
		}
		if isEnum {
			valExpr = &constExpr{kind: constExprEnumVal, inner: valExpr}
		}
		if !f.allowExpansion(32 + len(attrName)) {
			return nil
		}
		fields[attrName] = valExpr
	}
	if len(fields) == 0 && !isDataclass {
		return nil
	}
	return &constExpr{kind: constExprMap, fields: fields, isDataclass: isDataclass}
}

func (f *sourceFile) buildDictConstExpr(dict *sitter.Node, env *scope, depth int) *constExpr {
	keys, complete := f.literalKeys(dict)
	if !complete || len(keys) == 0 {
		return nil
	}
	fields := make(map[string]*constExpr, len(keys))
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if valExpr := f.buildConstExprDepth(keys[k], env, depth+1); valExpr != nil {
			if !f.allowExpansion(32 + len(k)) {
				return nil
			}
			fields[k] = valExpr
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return &constExpr{kind: constExprMap, fields: fields}
}

func (f *sourceFile) buildNamespaceConstExpr(args *sitter.Node, env *scope, depth int) *constExpr {
	fields := make(map[string]*constExpr)
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			if arg.Kind() == "dictionary_splat" || arg.Kind() == "list_splat" {
				return nil
			}
			continue
		}
		name := f.text(arg.ChildByFieldName("name"))
		if valExpr := f.buildConstExprDepth(arg.ChildByFieldName("value"), env, depth+1); valExpr != nil {
			if !f.allowExpansion(32 + len(name)) {
				return nil
			}
			fields[name] = valExpr
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return &constExpr{kind: constExprMap, fields: fields}
}

func (f *sourceFile) moduleAttrSymbol(obj *sitter.Node, attr string, env *scope) symbol {
	if obj == nil || attr == "" {
		return symbol{}
	}
	var dotted string
	switch obj.Kind() {
	case "identifier", "attribute":
		dotted = f.text(obj)
	default:
		return symbol{}
	}
	root, rest, hasDot := strings.Cut(dotted, ".")
	b := env.lookup(root)
	if b.qualified == "" || b.qualified == serverInstance {
		return symbol{}
	}
	modName := b.qualified
	if hasDot {
		modName += "." + rest
	}
	resolvedMod := f.moduleName(modName, true)
	if resolvedMod == "" {
		return symbol{}
	}
	if !f.allowExpansion(len(resolvedMod) + len(attr)) {
		return symbol{}
	}
	return symbol{file: f.modules[resolvedMod], name: attr}
}

func (f *sourceFile) buildConstExpr(n *sitter.Node, env *scope) *constExpr {
	return f.buildConstExprDepth(n, env, 0)
}

func (f *sourceFile) buildConstExprDepth(n *sitter.Node, env *scope, depth int) *constExpr {
	if depth > maxConstDepth || f.remaining < 0 || n == nil {
		return nil
	}
	for pdepth := 0; n != nil && n.Kind() == "parenthesized_expression"; pdepth++ {
		if pdepth >= maxDepth {
			return nil
		}
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	if s := f.literal(n); s != nil {
		if !f.allowExpansion(16 + len(*s)) {
			return nil
		}
		return &constExpr{kind: constExprString, str: *s}
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		reassigned, local := env.writes[name]
		if reassigned || (!local && f.unstable[name]) {
			return nil
		}
		b := env.lookup(name)
		if b.constVal != nil {
			return b.constVal
		}
		if b.constant != nil {
			return &constExpr{kind: constExprString, str: *b.constant}
		}
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &constExpr{kind: constExprImport, ref: b.imported}
		}
	case "attribute":
		obj := n.ChildByFieldName("object")
		attr := f.text(n.ChildByFieldName("attribute"))
		if attr == "" {
			return nil
		}
		if sym := f.moduleAttrSymbol(obj, attr, env); sym.file != "" {
			if !f.allowExpansion(32 + len(attr)) {
				return nil
			}
			return &constExpr{kind: constExprImport, ref: sym}
		}
		base := f.buildConstExprDepth(obj, env, depth+1)
		if base == nil {
			return nil
		}
		if resolved := evalLocalConstMember(base, attr); resolved != nil {
			return resolved
		}
		if !exprHasImport(base) {
			return nil
		}
		if !f.allowExpansion(32 + len(attr)) {
			return nil
		}
		return &constExpr{kind: constExprMember, base: base, member: attr}
	case "subscript":
		obj := n.ChildByFieldName("value")
		key := f.metadataLiteral(n.ChildByFieldName("subscript"), env)
		if key == nil {
			return nil
		}
		base := f.buildConstExprDepth(obj, env, depth+1)
		if base == nil {
			return nil
		}
		if resolved := evalLocalConstMember(base, *key); resolved != nil {
			return resolved
		}
		if !exprHasImport(base) {
			return nil
		}
		if !f.allowExpansion(32 + len(*key)) {
			return nil
		}
		return &constExpr{kind: constExprMember, base: base, member: *key}
	case "dictionary":
		return f.buildDictConstExpr(n, env, depth)
	case "call":
		fn := n.ChildByFieldName("function")
		args := n.ChildByFieldName("arguments")
		if fn == nil {
			return nil
		}
		if fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "get" {
			var posArgs []*sitter.Node
			hasOther := false
			for arg := range children(args) {
				if arg.Kind() == "keyword_argument" || arg.Kind() == "dictionary_splat" || arg.Kind() == "list_splat" {
					hasOther = true
					break
				}
				posArgs = append(posArgs, arg)
			}
			if !hasOther && len(posArgs) == 1 {
				key := f.metadataLiteral(posArgs[0], env)
				if key != nil {
					base := f.buildConstExprDepth(fn.ChildByFieldName("object"), env, depth+1)
					if base != nil {
						if resolved := evalLocalConstMember(base, *key); resolved != nil {
							return resolved
						}
						if exprHasImport(base) && f.allowExpansion(32+len(*key)) {
							return &constExpr{kind: constExprMember, base: base, member: *key}
						}
					}
				}
			}
			return nil
		}
		if env.resolve(f.text(fn)) == "types.SimpleNamespace" {
			return f.buildNamespaceConstExpr(args, env, depth)
		}
		if fn.Kind() == "identifier" {
			b := env.lookup(f.text(fn))
			if b.constVal != nil && b.constVal.isDataclass {
				fields := maps.Clone(b.constVal.fields)
				if fields == nil {
					fields = make(map[string]*constExpr)
				}
				for arg := range children(args) {
					if arg.Kind() != "keyword_argument" {
						continue
					}
					k := f.text(arg.ChildByFieldName("name"))
					if valExpr := f.buildConstExprDepth(arg.ChildByFieldName("value"), env, depth+1); valExpr != nil {
						fields[k] = valExpr
					} else {
						delete(fields, k)
					}
				}
				return &constExpr{kind: constExprMap, fields: fields}
			}
		}
	}
	return nil
}

func exprHasImport(e *constExpr) bool {
	if e == nil {
		return false
	}
	switch e.kind {
	case constExprImport:
		return true
	case constExprMember:
		return exprHasImport(e.base)
	case constExprEnumVal:
		return exprHasImport(e.inner)
	default:
		return false
	}
}

func evalLocalConstMember(base *constExpr, member string) *constExpr {
	if base == nil {
		return nil
	}
	switch base.kind {
	case constExprEnumVal:
		if member == "value" {
			return base.inner
		}
	case constExprMap:
		return base.fields[member]
	}
	return nil
}

func evalLocalConstString(expr *constExpr, budget *int, depth int) *string {
	if expr == nil || depth > maxConstDepth {
		return nil
	}
	*budget -= 8
	if *budget < 0 {
		return nil
	}
	switch expr.kind {
	case constExprString:
		*budget -= len(expr.str)
		if *budget < 0 {
			return nil
		}
		s := expr.str
		return &s
	case constExprEnumVal:
		return evalLocalConstString(expr.inner, budget, depth+1)
	}
	return nil
}

func (f *sourceFile) dottedConstExpr(n *sitter.Node, env *scope) *constExpr {
	if n == nil || n.Kind() != "dotted_name" {
		return nil
	}
	txt := f.text(n)
	if !strings.Contains(txt, ".") {
		return nil
	}
	parts := strings.Split(txt, ".")
	if len(parts) < 2 {
		return nil
	}
	// Check module-prefixed reference first (e.g. mod.ToolName.AUDIT).
	for split := len(parts) - 1; split >= 1; split-- {
		modPrefix := strings.Join(parts[:split], ".")
		root, rest, hasDot := strings.Cut(modPrefix, ".")
		b := env.lookup(root)
		if b.qualified != "" && b.qualified != serverInstance {
			modName := b.qualified
			if hasDot {
				modName += "." + rest
			}
			if resolvedMod := f.moduleName(modName, true); resolvedMod != "" {
				cur := &constExpr{kind: constExprImport, ref: symbol{file: f.modules[resolvedMod], name: parts[split]}}
				for _, p := range parts[split+1:] {
					cur = &constExpr{kind: constExprMember, base: cur, member: p}
				}
				return cur
			}
		}
	}
	head := parts[0]
	reassigned, local := env.writes[head]
	if reassigned || (!local && f.unstable[head]) {
		return nil
	}
	b := env.lookup(head)
	var cur *constExpr
	switch {
	case b.constVal != nil:
		cur = b.constVal
	case b.imported.file != "":
		cur = &constExpr{kind: constExprImport, ref: b.imported}
	default:
		return nil
	}
	for _, p := range parts[1:] {
		if resolved := evalLocalConstMember(cur, p); resolved != nil {
			cur = resolved
		} else if exprHasImport(cur) {
			cur = &constExpr{kind: constExprMember, base: cur, member: p}
		} else {
			return nil
		}
	}
	return cur
}

func resolveConstExport(modules map[string]*moduleSummary, ref symbol) *constExpr {
	var visited [maxReExports + 1]symbol
	cur := ref
	for i := range visited {
		m := modules[cur.file]
		if m == nil || slices.Contains(visited[:i], cur) {
			break
		}
		visited[i] = cur
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			break
		}
		if e.constVal != nil {
			return e.constVal
		}
		if e.promptConst != nil {
			return e.promptConst
		}
		if e.ref.file == "" {
			break
		}
		cur = e.ref
	}
	return nil
}

func (m *moduleSummary) evalConstExpr(modules map[string]*moduleSummary, expr *constExpr, depth int) (*constExpr, bool) {
	if !m.allowExpansion(16) || depth > 16 || expr == nil {
		return nil, false
	}
	switch expr.kind {
	case constExprString, constExprMap:
		return expr, true
	case constExprEnumVal:
		return m.evalConstExpr(modules, expr.inner, depth+1)
	case constExprImport:
		target := resolveConstExport(modules, expr.ref)
		if target == nil {
			return nil, false
		}
		return m.evalConstExpr(modules, target, depth+1)
	case constExprMember:
		base, ok := m.evalConstExpr(modules, expr.base, depth+1)
		if !ok || base == nil {
			return nil, false
		}
		if expr.member == "value" && base.kind == constExprEnumVal {
			return m.evalConstExpr(modules, base.inner, depth+1)
		}
		if base.kind == constExprMap {
			member := base.fields[expr.member]
			if member == nil {
				return nil, false
			}
			// Preserve Enum member wrapping so .value works across module boundaries.
			if member.kind == constExprEnumVal {
				return member, true
			}
			return m.evalConstExpr(modules, member, depth+1)
		}
		return nil, false
	default:
		return nil, false
	}
}

func (m *moduleSummary) evalConstString(modules map[string]*moduleSummary, expr *constExpr) *string {
	res, ok := m.evalConstExpr(modules, expr, 0)
	if !ok || res == nil {
		return nil
	}
	if res.kind == constExprEnumVal {
		res, ok = m.evalConstExpr(modules, res.inner, 1)
		if !ok || res == nil {
			return nil
		}
	}
	if res.kind != constExprString {
		return nil
	}
	if !m.allowExpansion(len(res.str)) {
		return nil
	}
	s := res.str
	return &s
}

func (f *sourceFile) recordFunctionParams(fnID uint64, fn *sitter.Node, skipFirst bool) {
	var names []string
	first := true
	for param := range children(fn.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		}
		if skipFirst && first {
			first = false
			continue
		}
		first = false
		if ident := parameterName(param); ident != nil {
			names = append(names, f.text(ident))
		}
	}
	if len(names) > 0 {
		f.fnParamNames[fnID] = names
	}
}

func (f *sourceFile) collectServerCallArgs(args *sitter.Node, env *scope) []callArgOrigin {
	var out []callArgOrigin
	pos := 0
	listSplat := false
	dictSplat := false
	keywordServer := false
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat":
			listSplat = true
		case "dictionary_splat":
			dictSplat = true
		case "keyword_argument":
			kw := f.text(arg.ChildByFieldName("name"))
			ab := f.serverValue(arg.ChildByFieldName("value"), env)
			before := len(out)
			if ab.origin.kind != originNone {
				out = append(out, callArgOrigin{paramIdx: -1, keyword: kw, origin: ab.origin})
			}
			for _, prop := range slices.Sorted(maps.Keys(ab.objOriginProps)) {
				out = append(out, callArgOrigin{paramIdx: -1, keyword: kw, prop: prop, origin: ab.objOriginProps[prop]})
			}
			if len(out) > before {
				keywordServer = true
			}
		default:
			pos++
			if listSplat {
				continue
			}
			ab := f.serverValue(arg, env)
			if ab.origin.kind != originNone {
				out = append(out, callArgOrigin{paramIdx: pos - 1, origin: ab.origin})
			}
			for _, prop := range slices.Sorted(maps.Keys(ab.objOriginProps)) {
				out = append(out, callArgOrigin{paramIdx: pos - 1, prop: prop, origin: ab.objOriginProps[prop]})
			}
		}
	}
	if dictSplat && keywordServer {
		return nil
	}
	return out
}

func (f *sourceFile) observeServerCall(call *sitter.Node, env *scope, state walkState) {
	if call == nil || f.remaining < 0 {
		return
	}
	fn := call.ChildByFieldName("function")
	if fn == nil {
		return
	}
	if state.keyLoop == nil || !f.recordDictKeyLoopCall(call, fn, env, state.keyLoop) {
		f.recordDictKeyCall(call, fn, env, state)
	}
	if fn.Kind() == "attribute" && state.moduleLoop != nil {
		obj := fn.ChildByFieldName("object")
		if obj != nil && obj.Kind() == "identifier" && f.text(obj) == state.moduleLoop.varName &&
			f.text(fn.ChildByFieldName("attribute")) == "register" {
			args := f.collectServerCallArgs(call.ChildByFieldName("arguments"), env)
			if len(args) > 0 && f.allowExpansion(32+len(args)*24) {
				f.moduleCallEdges = append(f.moduleCallEdges, moduleCallEdge{
					list: state.moduleLoop.list,
					edge: serverCallEdge{args: args},
				})
			}
			return
		}
	}
	var edge serverCallEdge
	forwardName := ""
	switch fn.Kind() {
	case "identifier":
		fnName := f.text(fn)
		b := env.lookup(fnName)
		switch {
		case b.fn != nil:
			edge.localFnID = b.fn.id
		case b.classID != 0:
			edge.localClsID = b.classID
			edge.localFnID = f.classCtors[b.classID]
		case b.imported.file != "":
			edge.imported = b.imported
		case env.parent != nil && !b.parameter:
			forwardName = fnName
		default:
			return
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(fn.ChildByFieldName("object"), f.text(fn.ChildByFieldName("attribute")), env); sym.file != "" {
			edge.imported = sym
		} else {
			return
		}
	default:
		return
	}
	edge.args = f.collectServerCallArgs(call.ChildByFieldName("arguments"), env)
	if len(edge.args) == 0 {
		return
	}
	if f.allowExpansion(32 + len(edge.args)*24) {
		if forwardName != "" {
			f.forwardServerCalls = append(f.forwardServerCalls, forwardServerCall{fnName: forwardName, edge: edge})
		} else {
			f.serverCallEdges = append(f.serverCallEdges, edge)
		}
	}
}

func (f *sourceFile) recordDictKeyLoopCall(call, callee *sitter.Node, env *scope, ctx *keyDictLoopCtx) bool {
	if call == nil || callee == nil || env == nil || ctx == nil || f.remaining < 0 {
		return false
	}
	ref, ok := f.callsiteSummaryRef(callee, env)
	if !ok {
		return false
	}
	if ref.local && f.dictKeyHelpers[ref.fnID] == nil {
		return false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return false
	}
	spec := &pendingDictKeyLoop{keys: ctx.keys, helper: ref}
	hasKey, hasServer := false, false
	serverCount := 0
	var serverBinding binding
	pos := 0
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat", "dictionary_splat":
			return false
		case "keyword_argument":
			kw := f.text(arg.ChildByFieldName("name"))
			val := arg.ChildByFieldName("value")
			if val == nil {
				return false
			}
			if val.Kind() == "identifier" && f.text(val) == ctx.varName {
				if hasKey {
					return false
				}
				hasKey = true
				spec.keyArgKeyword = kw
				continue
			}
			sv := f.serverValue(val, env)
			if sv.low == nil && (sv.qualified == serverInstance || sv.origin.kind != originNone) {
				serverCount++
				if serverCount > 1 {
					return false
				}
				hasServer = true
				spec.serverArgKeyword = kw
				serverBinding = sv
			}
		default:
			pos++
			if arg.Kind() == "identifier" && f.text(arg) == ctx.varName {
				if hasKey {
					return false
				}
				hasKey = true
				spec.keyArgPos = pos
				continue
			}
			sv := f.serverValue(arg, env)
			if sv.low == nil && (sv.qualified == serverInstance || sv.origin.kind != originNone) {
				serverCount++
				if serverCount > 1 {
					return false
				}
				hasServer = true
				spec.serverArgPos = pos
				serverBinding = sv
			}
		}
	}
	if !hasKey || !hasServer {
		return false
	}
	if !f.allowExpansion(64 + len(f.path) + len(ctx.varName)) {
		return false
	}
	reg := pendingLoopReg{
		site:       *f.location(call),
		inheritDoc: true,
		dictKey:    spec,
	}
	if serverBinding.qualified == serverInstance {
		if serverBinding.origin.kind == originConcrete && serverBinding.origin.instance != (serverInstanceKey{}) {
			reg.serverKey = serverBinding.origin.instance
		}
		f.pendingLoops = append(f.pendingLoops, reg)
		return true
	}
	f.deferredLoops = append(f.deferredLoops, deferredLoopReg{
		origin: serverBinding.origin,
		loop:   reg,
	})
	return true
}

func (f *sourceFile) recordDictKeyCall(call, callee *sitter.Node, env *scope, state walkState) {
	if call == nil || callee == nil || env == nil || f.remaining < 0 || len(f.pendingDictKeyCalls) >= 4096 {
		return
	}
	ref, ok := f.callsiteSummaryRef(callee, env)
	if !ok {
		return
	}
	if ref.local && f.dictKeyHelpers[ref.fnID] == nil {
		return
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	dc := pendingDictKeyCall{
		site:    *f.location(call),
		helper:  ref,
		loop:    state.loop,
		sdkLine: f.sdkLine,
	}
	hasAnyServer := false
	pos := 0
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat", "dictionary_splat":
			dc.hasSplat = true
		case "keyword_argument":
			kw := f.text(arg.ChildByFieldName("name"))
			val := arg.ChildByFieldName("value")
			if val == nil {
				continue
			}
			entry := dictKeyCallArg{
				keyword: kw,
				litKey:  f.metadataLiteral(val, env),
			}
			sv := f.serverValue(val, env)
			if sv.low == nil && (sv.qualified == serverInstance || sv.origin.kind != originNone) {
				entry.hasServer = true
				entry.serverConcrete = sv.qualified == serverInstance
				entry.serverOrigin = sv.origin
				hasAnyServer = true
			}
			dc.args = append(dc.args, entry)
		default:
			pos++
			entry := dictKeyCallArg{
				pos:    pos,
				litKey: f.metadataLiteral(arg, env),
			}
			sv := f.serverValue(arg, env)
			if sv.low == nil && (sv.qualified == serverInstance || sv.origin.kind != originNone) {
				entry.hasServer = true
				entry.serverConcrete = sv.qualified == serverInstance
				entry.serverOrigin = sv.origin
				hasAnyServer = true
			}
			dc.args = append(dc.args, entry)
		}
	}
	if !ref.local && !hasAnyServer && !dc.hasSplat {
		return
	}
	if !f.allowExpansion(64 + len(f.path) + len(dc.args)*16) {
		return
	}
	f.pendingDictKeyCalls = append(f.pendingDictKeyCalls, dc)
}

func resolveModuleList(modules map[string]*moduleSummary, mod *moduleSummary, expr *moduleListExpr, seen []symbol, depth int, budget *int) []string {
	if expr == nil || depth > maxPropDepth || *budget < 0 {
		return nil
	}
	if !expr.imported {
		if len(expr.refs) > maxStaticListItems {
			return nil
		}
		return slices.Clone(expr.refs)
	}
	*budget -= 16
	if *budget < 0 {
		return nil
	}
	ref := expr.importRef
	if ref.file == "" || ref.name == "" || slices.Contains(seen, ref) {
		return nil
	}
	seen = append(seen, ref)
	target := modules[ref.file]
	if target == nil || !target.allowExpansion(16) {
		return nil
	}
	e, ok := target.exports[ref.name]
	if !ok || e.unstable {
		return nil
	}
	if e.ref.file != "" {
		return resolveModuleList(modules, mod, &moduleListExpr{importRef: e.ref, imported: true}, seen, depth+1, budget)
	}
	if e.moduleList != nil {
		return resolveModuleList(modules, mod, e.moduleList, seen, depth+1, budget)
	}
	return nil
}

func expandModuleCallEdges(modules map[string]*moduleSummary) {
	for _, file := range slices.Sorted(maps.Keys(modules)) {
		mod := modules[file]
		if mod == nil || len(mod.moduleCallEdges) == 0 {
			continue
		}
		for _, mce := range mod.moduleCallEdges {
			if mod.remaining < 0 {
				return
			}
			targets := resolveModuleList(modules, mod, mce.list, nil, 0, &mod.remaining)
			for _, targetFile := range targets {
				if targetFile == "" || modules[targetFile] == nil || !mod.allowExpansion(32+len(targetFile)) {
					continue
				}
				edge := mce.edge
				edge.imported = symbol{file: targetFile, name: "register"}
				mod.serverCallEdges = append(mod.serverCallEdges, edge)
			}
		}
	}
}

func (f *sourceFile) observeServerMount(call *sitter.Node, env *scope) {
	if call == nil || f.remaining < 0 {
		return
	}
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" {
		return
	}
	method := f.text(fn.ChildByFieldName("attribute"))
	if method != "mount" && method != "import_server" {
		return
	}
	receiver := f.serverValue(fn.ChildByFieldName("object"), env)
	if receiver.low != nil || (receiver.qualified != serverInstance && receiver.origin.kind == originNone) {
		return
	}
	if receiver.origin.kind == originNone && receiver.qualified != serverInstance {
		return
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	var namespaceNode *sitter.Node
	var namedServerArg *sitter.Node
	hasNamespace := false
	var pos []*sitter.Node
	for arg := range children(args) {
		switch arg.Kind() {
		case "keyword_argument":
			name := f.text(arg.ChildByFieldName("name"))
			value := arg.ChildByFieldName("value")
			switch name {
			case "namespace", "prefix":
				if u := unwrapPyParens(value); u != nil && u.Kind() == "none" {
					hasNamespace = false
					namespaceNode = nil
				} else if !hasNamespace {
					namespaceNode = value
					hasNamespace = true
				}
			case "server", "child":
				namedServerArg = value
			}
		case "list_splat", "dictionary_splat":
			return
		default:
			pos = append(pos, arg)
		}
	}
	isServerArg := func(n *sitter.Node) bool {
		if n == nil {
			return false
		}
		v := f.serverValue(n, env)
		return v.qualified == serverInstance || v.low != nil || v.origin.kind != originNone
	}
	childNode := namedServerArg
	if childNode == nil {
		switch len(pos) {
		case 0:
			return
		case 1:
			if !isServerArg(pos[0]) {
				return
			}
			childNode = pos[0]
		default:
			firstServer, secondServer := isServerArg(pos[0]), isServerArg(pos[1])
			switch {
			case firstServer && !secondServer && !hasNamespace:
				childNode, namespaceNode, hasNamespace = pos[0], pos[1], true
			case !firstServer && secondServer && !hasNamespace:
				childNode, namespaceNode, hasNamespace = pos[1], pos[0], true
			case firstServer:
				childNode = pos[0]
			case secondServer:
				childNode = pos[1]
				if !hasNamespace {
					namespaceNode, hasNamespace = pos[0], true
				}
			default:
				return
			}
		}
	}
	if hasNamespace && namespaceNode != nil {
		if u := unwrapPyParens(namespaceNode); u != nil && u.Kind() == "none" {
			hasNamespace = false
			namespaceNode = nil
		}
	}
	child := f.serverValue(childNode, env)
	if child.origin.kind == originNone {
		return
	}
	parent := receiver
	if parent.origin.kind == originNone {
		return
	}
	var namespaceExpr *constExpr
	if hasNamespace && namespaceNode != nil {
		if lit := f.metadataLiteral(namespaceNode, env); lit != nil {
			namespaceExpr = &constExpr{kind: constExprString, str: *lit}
		} else {
			namespaceExpr = f.buildConstExpr(namespaceNode, env)
		}
	}
	loc := *f.location(call)
	if !f.allowExpansion(64 + len(loc.Path)) {
		return
	}
	f.serverMounts = append(f.serverMounts, serverMountEdge{
		parentOrigin: parent.origin,
		childOrigin:  child.origin,
		namespace:    namespaceExpr,
		hasNamespace: hasNamespace,
		location:     loc,
	})
}

func (f *sourceFile) resolveForwardServerCalls(global *scope) {
	for _, fc := range f.forwardServerCalls {
		b := global.names[fc.fnName]
		edge := fc.edge
		switch {
		case b.fn != nil:
			edge.localFnID = b.fn.id
		case b.classID != 0:
			edge.localClsID = b.classID
			edge.localFnID = f.classCtors[b.classID]
		case b.imported.file != "":
			edge.imported = b.imported
		default:
			continue
		}
		f.serverCallEdges = append(f.serverCallEdges, edge)
	}
}

func (f *sourceFile) provisionalServer(origin serverOrigin) *lowServer {
	for _, s := range f.lowInstances {
		if s.provisional && s.origin == origin {
			return s
		}
	}
	if !f.allowExpansion(128) {
		return nil
	}
	s := &lowServer{
		key:         f.newProvisionalKey(),
		provisional: true,
		origin:      origin,
		branches:    make(map[string]*sitter.Node),
		resources:   new(resourceDispatch),
	}
	// Key provisional instances by unique synthetic uintptr distinct from CST nodes.
	synthPtr := uintptr(s.key.id) | (uintptr(1) << 62)
	f.lowInstances[synthPtr] = s
	return s
}

func resolveServerExport(modules map[string]*moduleSummary, ref symbol, budget *int) (*moduleSummary, export) {
	var visited [maxReExports + 1]symbol
	cur := ref
	for i := range visited {
		*budget -= 16
		if *budget < 0 {
			return nil, export{}
		}
		m := modules[cur.file]
		if m == nil || slices.Contains(visited[:i], cur) {
			return nil, export{}
		}
		visited[i] = cur
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			return nil, export{}
		}
		if e.ref.file != "" {
			cur = e.ref
			continue
		}
		return m, e
	}
	return nil, export{}
}

func resolveFactoryTarget(modules map[string]*moduleSummary, file string, fnID uint64, seen []propParamSlot, depth int, budget *int) (serverKind, *fastWrapperClass) {
	if depth > maxPropDepth {
		return unknownServer, nil
	}
	*budget -= 16
	if *budget < 0 {
		return unknownServer, nil
	}
	m := modules[file]
	if m == nil {
		return unknownServer, nil
	}
	key := propParamSlot{file: file, fnID: fnID}
	if slices.Contains(seen, key) {
		return unknownServer, nil
	}
	seen = append(seen, key)
	if k, ok := m.fnDeclaredKinds[fnID]; ok && k != unknownServer {
		return k, nil
	}
	ret, ok := m.fnReturnOrigins[fnID]
	if !ok {
		return unknownServer, nil
	}
	switch ret.kind {
	case originConcrete:
		return ret.role, ret.wrapper
	case originFactoryCall:
		if ret.localFnID != 0 {
			return resolveFactoryTarget(modules, file, ret.localFnID, seen, depth+1, budget)
		}
		if ret.ref.file != "" {
			tmod, exp := resolveServerExport(modules, ret.ref, budget)
			if tmod != nil {
				if exp.class != nil && exp.class.wrapper != nil {
					return fastServer, exp.class.wrapper
				}
				if exp.subclass != unknownServer {
					var wrapper *fastWrapperClass
					if exp.class != nil {
						wrapper = exp.class.wrapper
					}
					return exp.subclass, wrapper
				}
				if exp.fn != nil && exp.fn.id != 0 {
					return resolveFactoryTarget(modules, tmod.path, exp.fn.id, seen, depth+1, budget)
				}
			}
		}
	case originImport:
		tmod, exp := resolveServerExport(modules, ret.ref, budget)
		if tmod != nil {
			if exp.class != nil && exp.class.wrapper != nil {
				return fastServer, exp.class.wrapper
			}
			if exp.subclass != unknownServer {
				var wrapper *fastWrapperClass
				if exp.class != nil {
					wrapper = exp.class.wrapper
				}
				return exp.subclass, wrapper
			}
			if exp.fn != nil && exp.fn.id != 0 {
				return resolveFactoryTarget(modules, tmod.path, exp.fn.id, seen, depth+1, budget)
			}
			switch exp.origin.kind {
			case originConcrete:
				return exp.origin.role, exp.origin.wrapper
			case originFactoryCall:
				if exp.origin.localFnID != 0 {
					return resolveFactoryTarget(modules, tmod.path, exp.origin.localFnID, seen, depth+1, budget)
				}
				if exp.origin.ref.file != "" {
					rmod, rexp := resolveServerExport(modules, exp.origin.ref, budget)
					if rmod != nil {
						if rexp.class != nil && rexp.class.wrapper != nil {
							return fastServer, rexp.class.wrapper
						}
						if rexp.subclass != unknownServer {
							var wrapper *fastWrapperClass
							if rexp.class != nil {
								wrapper = rexp.class.wrapper
							}
							return rexp.subclass, wrapper
						}
						if rexp.fn != nil && rexp.fn.id != 0 {
							return resolveFactoryTarget(modules, rmod.path, rexp.fn.id, seen, depth+1, budget)
						}
					}
				}
			case originImport:
				if exp.origin.ref.file != "" {
					rmod, rexp := resolveServerExport(modules, exp.origin.ref, budget)
					if rmod != nil && rexp.origin.kind == originConcrete {
						return rexp.origin.role, rexp.origin.wrapper
					}
				}
			}
		}
	}
	return unknownServer, nil
}

func resolveStaticServerOrigin(modules map[string]*moduleSummary, mod *moduleSummary, origin serverOrigin, seenRefs []symbol, depth int) []propResolvedServer {
	if depth > maxPropDepth || mod == nil {
		return nil
	}
	switch origin.kind {
	case originConcrete:
		if origin.role != unknownServer || origin.wrapper != nil {
			role := origin.role
			if role == unknownServer && origin.wrapper != nil {
				role = fastServer
			}
			return []propResolvedServer{{role: role, instance: origin.instance, depth: 0, wrapper: origin.wrapper}}
		}
	case originImport:
		if slices.Contains(seenRefs, origin.ref) {
			return nil
		}
		seenRefs = append(seenRefs, origin.ref)
		tmod, exp := resolveServerExport(modules, origin.ref, &mod.remaining)
		if tmod != nil {
			if exp.subclass != unknownServer {
				var wrapper *fastWrapperClass
				if exp.class != nil {
					wrapper = exp.class.wrapper
				}
				return []propResolvedServer{{role: exp.subclass, instance: origin.instance, depth: 0, wrapper: wrapper}}
			}
			if exp.origin.kind != originNone {
				return resolveStaticServerOrigin(modules, tmod, exp.origin, seenRefs, depth+1)
			}
		}
	case originFactoryCall:
		var r serverKind
		var wrapper *fastWrapperClass
		if origin.localFnID != 0 {
			r, wrapper = resolveFactoryTarget(modules, mod.path, origin.localFnID, nil, 0, &mod.remaining)
		} else if origin.ref.file != "" {
			tmod, exp := resolveServerExport(modules, origin.ref, &mod.remaining)
			if tmod != nil {
				switch {
				case exp.class != nil && exp.class.wrapper != nil:
					r, wrapper = fastServer, exp.class.wrapper
				case exp.subclass != unknownServer:
					r = exp.subclass
					if exp.class != nil {
						wrapper = exp.class.wrapper
					}
				case exp.fn != nil && exp.fn.id != 0:
					r, wrapper = resolveFactoryTarget(modules, tmod.path, exp.fn.id, nil, 0, &mod.remaining)
				case exp.origin.kind != originNone:
					if resolved := resolveStaticServerOrigin(modules, tmod, exp.origin, seenRefs, depth+1); len(resolved) > 0 {
						role := resolved[0].role
						if role == unknownServer && resolved[0].wrapper != nil {
							role = fastServer
						}
						return []propResolvedServer{{role: role, instance: origin.instance, depth: 0, wrapper: resolved[0].wrapper}}
					}
				}
			}
		}
		if r != unknownServer || wrapper != nil {
			if r == unknownServer {
				r = fastServer
			}
			return []propResolvedServer{{role: r, instance: origin.instance, depth: 0, wrapper: wrapper}}
		}
	}
	return nil
}

func propagateServers(ctx context.Context, files []string, modules map[string]*moduleSummary) {
	expandModuleCallEdges(modules)
	paramBindings := make(map[propParamSlot][]propResolvedServer)
	fieldBindings := make(map[propFieldSlot][]propResolvedServer)
	type seenKey struct {
		isField bool
		param   propParamSlot
		field   propFieldSlot
		role    serverKind
		inst    serverInstanceKey
	}
	seen := make(map[seenKey]int)
	var queue []propQueueItem

	enqueueParam := func(slot propParamSlot, val propResolvedServer) {
		if val.role == unknownServer || val.depth > maxPropDepth {
			return
		}
		k := seenKey{param: slot, role: val.role, inst: val.instance}
		if prevDepth, ok := seen[k]; ok && val.depth >= prevDepth {
			return
		}
		if len(paramBindings[slot]) >= 32 {
			return
		}
		seen[k] = val.depth
		paramBindings[slot] = append(paramBindings[slot], val)
		queue = append(queue, propQueueItem{param: slot, val: val})
	}
	enqueueField := func(slot propFieldSlot, val propResolvedServer) {
		if val.role == unknownServer || val.depth > maxPropDepth {
			return
		}
		k := seenKey{isField: true, field: slot, role: val.role, inst: val.instance}
		if prevDepth, ok := seen[k]; ok && val.depth >= prevDepth {
			return
		}
		if len(fieldBindings[slot]) >= 32 {
			return
		}
		seen[k] = val.depth
		fieldBindings[slot] = append(fieldBindings[slot], val)
		queue = append(queue, propQueueItem{isField: true, field: slot, val: val})
	}

	resolveStaticOrigin := func(mod *moduleSummary, origin serverOrigin, seenRefs []symbol, depth int) []propResolvedServer {
		return resolveStaticServerOrigin(modules, mod, origin, seenRefs, depth)
	}

	resolveCallTarget := func(mod *moduleSummary, edge serverCallEdge) (*moduleSummary, uint64) {
		targetMod := mod
		targetFnID := edge.localFnID
		if targetFnID == 0 && edge.localClsID != 0 {
			targetFnID = mod.classCtors[edge.localClsID]
		}
		if edge.imported.file != "" {
			tmod, exp := resolveServerExport(modules, edge.imported, &mod.remaining)
			if tmod == nil {
				return nil, 0
			}
			targetMod = tmod
			switch {
			case exp.ctorFnID != 0:
				targetFnID = exp.ctorFnID
			case exp.fn != nil:
				targetFnID = exp.fn.id
			default:
				targetFnID = 0
			}
		}
		if targetMod == nil || targetFnID == 0 {
			return nil, 0
		}
		return targetMod, targetFnID
	}

	resolveArgParamIdx := func(targetMod *moduleSummary, targetFnID uint64, arg callArgOrigin) int {
		if arg.keyword == "" {
			return arg.paramIdx
		}
		names := targetMod.fnParamNames[targetFnID]
		for i, name := range names {
			if name == arg.keyword {
				return i
			}
		}
		return -1
	}

	for _, file := range files {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, fe := range mod.fieldAssignEdges {
			for _, v := range resolveStaticOrigin(mod, fe.origin, nil, 0) {
				enqueueField(propFieldSlot{file: file, classID: fe.classID, field: fe.field}, v)
			}
		}
		for _, ce := range mod.serverCallEdges {
			targetMod, targetFnID := resolveCallTarget(mod, ce)
			if targetMod == nil {
				continue
			}
			for _, arg := range ce.args {
				pIdx := resolveArgParamIdx(targetMod, targetFnID, arg)
				if pIdx < 0 {
					continue
				}
				for _, v := range resolveStaticOrigin(mod, arg.origin, nil, 0) {
					enqueueParam(propParamSlot{file: targetMod.path, fnID: targetFnID, paramIdx: pIdx, prop: arg.prop}, propResolvedServer{
						role: v.role, instance: v.instance, depth: 1, wrapper: v.wrapper,
					})
				}
			}
		}
	}

	paramToCalls := make(map[propParamSlot][]struct {
		file string
		edge serverCallEdge
		arg  callArgOrigin
	})
	fieldToCalls := make(map[propFieldSlot][]struct {
		file string
		edge serverCallEdge
		arg  callArgOrigin
	})
	paramToFields := make(map[propParamSlot][]struct {
		file string
		edge fieldAssignEdge
	})
	for _, file := range files {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, fe := range mod.fieldAssignEdges {
			if fe.origin.kind == originParam || fe.origin.kind == originParamProp {
				slot := propParamSlot{file: file, fnID: fe.origin.fnID, paramIdx: fe.origin.paramIdx, prop: fe.origin.prop}
				paramToFields[slot] = append(paramToFields[slot], struct {
					file string
					edge fieldAssignEdge
				}{file: file, edge: fe})
			}
		}
		for _, ce := range mod.serverCallEdges {
			for _, arg := range ce.args {
				switch arg.origin.kind {
				case originParam, originParamProp:
					slot := propParamSlot{file: file, fnID: arg.origin.fnID, paramIdx: arg.origin.paramIdx, prop: arg.origin.prop}
					paramToCalls[slot] = append(paramToCalls[slot], struct {
						file string
						edge serverCallEdge
						arg  callArgOrigin
					}{file: file, edge: ce, arg: arg})
				case originClassField:
					slot := propFieldSlot{file: file, classID: arg.origin.classID, field: arg.origin.field}
					fieldToCalls[slot] = append(fieldToCalls[slot], struct {
						file string
						edge serverCallEdge
						arg  callArgOrigin
					}{file: file, edge: ce, arg: arg})
				}
			}
		}
	}

	for head := 0; head < len(queue); head++ {
		if ctx.Err() != nil {
			return
		}
		item := queue[head]
		if !item.isField {
			for _, fe := range paramToFields[item.param] {
				mod := modules[fe.file]
				if mod == nil || mod.remaining < 0 {
					continue
				}
				enqueueField(propFieldSlot{file: fe.file, classID: fe.edge.classID, field: fe.edge.field}, propResolvedServer{
					role: item.val.role, instance: item.val.instance, depth: item.val.depth, wrapper: item.val.wrapper,
				})
			}
			for _, entry := range paramToCalls[item.param] {
				mod := modules[entry.file]
				if mod == nil || !mod.allowExpansion(16) {
					continue
				}
				targetMod, targetFnID := resolveCallTarget(mod, entry.edge)
				if targetMod == nil {
					continue
				}
				pIdx := resolveArgParamIdx(targetMod, targetFnID, entry.arg)
				if pIdx < 0 {
					continue
				}
				enqueueParam(propParamSlot{file: targetMod.path, fnID: targetFnID, paramIdx: pIdx, prop: entry.arg.prop}, propResolvedServer{
					role: item.val.role, instance: item.val.instance, depth: item.val.depth + 1, wrapper: item.val.wrapper,
				})
			}
		} else {
			for _, entry := range fieldToCalls[item.field] {
				mod := modules[entry.file]
				if mod == nil || !mod.allowExpansion(16) {
					continue
				}
				targetMod, targetFnID := resolveCallTarget(mod, entry.edge)
				if targetMod == nil {
					continue
				}
				pIdx := resolveArgParamIdx(targetMod, targetFnID, entry.arg)
				if pIdx < 0 {
					continue
				}
				enqueueParam(propParamSlot{file: targetMod.path, fnID: targetFnID, paramIdx: pIdx, prop: entry.arg.prop}, propResolvedServer{
					role: item.val.role, instance: item.val.instance, depth: item.val.depth + 1, wrapper: item.val.wrapper,
				})
			}
		}
	}

	resolveOriginBindings := func(mod *moduleSummary, origin serverOrigin) []propResolvedServer {
		if res := resolveStaticOrigin(mod, origin, nil, 0); len(res) > 0 {
			return res
		}
		switch origin.kind {
		case originParam:
			return paramBindings[propParamSlot{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx}]
		case originParamProp:
			return paramBindings[propParamSlot{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx, prop: origin.prop}]
		case originClassField:
			return fieldBindings[propFieldSlot{file: mod.path, classID: origin.classID, field: origin.field}]
		default:
			return nil
		}
	}

	resolveFastOwner := func(resolved []propResolvedServer) (matched bool, owner serverInstanceKey, ambiguous bool) {
		for _, v := range resolved {
			if v.role != fastServer {
				continue
			}
			matched = true
			if v.instance == (serverInstanceKey{}) {
				continue
			}
			if owner == (serverInstanceKey{}) {
				owner = v.instance
			} else if owner != v.instance {
				ambiguous = true
			}
		}
		return matched, owner, ambiguous
	}

	for _, file := range files {
		mod := modules[file]
		if mod == nil {
			continue
		}
		// Remap typed parameter Server instances when a single concrete lowServer reaches that param.
		for _, paramInst := range slices.SortedFunc(maps.Keys(mod.typedParamSlots), cmpInstanceKey) {
			slot := mod.typedParamSlots[paramInst]
			vals := paramBindings[slot]
			var unique serverInstanceKey
			ambig := false
			for _, v := range vals {
				if v.role != lowLevelServer {
					continue
				}
				if unique == (serverInstanceKey{}) {
					unique = v.instance
				} else if unique != v.instance {
					ambig = true
					break
				}
			}
			if !ambig && unique != (serverInstanceKey{}) && unique != paramInst {
				mod.remapInstanceKey(paramInst, unique)
			}
		}

		// Commit deferred FastMCP tool registrations.
		addedFallbackGap := false
		for _, dt := range mod.deferredTools {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			matched, owner, ambiguousOwner := resolveFastOwner(resolveOriginBindings(mod, dt.origin))
			if !matched {
				if dt.fallbackGap != "" && mod.allowExpansion(64+len(mod.path)) {
					mod.registrations = append(mod.registrations, model.UnresolvedRegistration{
						Path: dt.site.Path, Line: dt.site.StartLine, Reason: dt.fallbackGap,
					})
					addedFallbackGap = true
				}
				continue
			}
			mod.materializedTools = true
			if owner != (serverInstanceKey{}) && !ambiguousOwner {
				dt.reg.serverKey = owner
			}
			mod.tools = append(mod.tools, dt.reg)
		}

		// Commit deferred wrapper-forwarded decorator registrations.
		for _, dw := range mod.deferredWrapperTools {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			resolved := resolveOriginBindings(mod, dw.origin)
			matched := false
			var owner serverInstanceKey
			ambiguousOwner := false
			for _, v := range resolved {
				if v.role == fastServer && v.wrapper != nil && v.wrapper.toolMethod(dw.method) {
					matched = true
					if v.instance != (serverInstanceKey{}) {
						if owner == (serverInstanceKey{}) {
							owner = v.instance
						} else if owner != v.instance {
							ambiguousOwner = true
						}
					}
				}
			}
			if !matched {
				continue
			}
			mod.materializedTools = true
			if owner != (serverInstanceKey{}) && !ambiguousOwner {
				dw.reg.serverKey = owner
			}
			mod.tools = append(mod.tools, dw.reg)
		}

		// Commit deferred FastMCP static loop registrations.
		for _, dl := range mod.deferredLoops {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			matched, owner, ambiguousOwner := resolveFastOwner(resolveOriginBindings(mod, dl.origin))
			if !matched {
				if dl.fallbackGap != "" && mod.allowExpansion(64+len(mod.path)) {
					mod.registrations = append(mod.registrations, model.UnresolvedRegistration{
						Path: dl.loop.site.Path, Line: dl.loop.site.StartLine, Reason: dl.fallbackGap,
					})
					addedFallbackGap = true
				}
				continue
			}
			if owner != (serverInstanceKey{}) && !ambiguousOwner {
				dl.loop.serverKey = owner
			}
			mod.pendingLoops = append(mod.pendingLoops, dl.loop)
		}

		// Resolve deferred server arguments on non-loop dict-key helper calls.
		for i := range mod.pendingDictKeyCalls {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			dc := &mod.pendingDictKeyCalls[i]
			for j := range dc.args {
				arg := &dc.args[j]
				if !arg.hasServer || arg.serverConcrete {
					continue
				}
				arg.resolvedMatched, arg.resolvedOwner, arg.resolvedAmbig = resolveFastOwner(resolveOriginBindings(mod, arg.serverOrigin))
			}
		}

		// Commit deferred FastMCP resource registrations.
		for _, dr := range mod.deferredResources {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			resolved := resolveOriginBindings(mod, dr.origin)
			matched := false
			for _, v := range resolved {
				if v.role == fastServer {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			mod.materializedResources = true
			mod.resources = append(mod.resources, dr.reg)
		}

		// Commit deferred FastMCP prompt registrations.
		for _, dp := range mod.deferredPrompts {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			resolved := resolveOriginBindings(mod, dp.origin)
			matched := false
			for _, v := range resolved {
				if v.role == fastServer {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			mod.materializedPrompts = true
			mod.prompts = append(mod.prompts, dp.reg)
		}

		// Commit deferred provisional low-level Server blocks.
		for _, provKey := range slices.SortedFunc(maps.Keys(mod.provisionalLows), cmpInstanceKey) {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			prov := mod.provisionalLows[provKey]
			resolved := resolveOriginBindings(mod, prov.origin)
			var matched []propResolvedServer
			seenInst := make(map[serverInstanceKey]bool)
			for _, v := range resolved {
				if v.role == lowLevelServer && !seenInst[v.instance] {
					seenInst[v.instance] = true
					matched = append(matched, v)
				}
			}
			if len(matched) == 0 {
				continue
			}
			slices.SortFunc(matched, func(a, b propResolvedServer) int {
				return cmpInstanceKey(a.instance, b.instance)
			})
			for _, m := range matched {
				mod.commitProvisionalLow(prov, m.instance)
			}
		}

		if addedFallbackGap {
			slices.SortStableFunc(mod.registrations, func(a, b model.UnresolvedRegistration) int {
				return cmp.Compare(a.Line, b.Line)
			})
		}
	}
}

type resolvedMountEdge struct {
	parent  serverInstanceKey
	child   serverInstanceKey
	segment string
}

func applyServerMounts(modules map[string]*moduleSummary) {
	sortedFiles := slices.Sorted(maps.Keys(modules))
	type nodeInfo struct {
		incoming int
		outgoing []resolvedMountEdge
	}
	nodes := make(map[serverInstanceKey]*nodeInfo)
	ensureNode := func(k serverInstanceKey) *nodeInfo {
		if n := nodes[k]; n != nil {
			return n
		}
		n := &nodeInfo{}
		nodes[k] = n
		return n
	}
	for _, file := range sortedFiles {
		mod := modules[file]
		if mod == nil || len(mod.serverMounts) == 0 {
			continue
		}
		for _, edge := range mod.serverMounts {
			segment := ""
			literal := false
			if edge.hasNamespace {
				if edge.namespace != nil {
					if s := mod.evalConstString(modules, edge.namespace); s != nil {
						segment = *s
						literal = true
					}
				}
				if !literal && mod.allowExpansion(64+len(edge.location.Path)) {
					mod.registrations = append(mod.registrations, model.UnresolvedRegistration{
						Path: edge.location.Path, Line: edge.location.StartLine, Reason: "computed_name",
					})
				}
			}
			parents := resolveStaticServerOrigin(modules, mod, edge.parentOrigin, nil, 0)
			children := resolveStaticServerOrigin(modules, mod, edge.childOrigin, nil, 0)
			for _, p := range parents {
				if p.role != fastServer {
					continue
				}
				for _, c := range children {
					if c.role != fastServer || c.instance == (serverInstanceKey{}) || p.instance == (serverInstanceKey{}) {
						continue
					}
					if p.instance == c.instance {
						continue
					}
					pn := ensureNode(p.instance)
					cn := ensureNode(c.instance)
					pn.outgoing = append(pn.outgoing, resolvedMountEdge{parent: p.instance, child: c.instance, segment: segment})
					cn.incoming++
					mod.composedSurfaces = true
				}
			}
		}
	}
	if len(nodes) == 0 {
		return
	}
	prefixes := make(map[serverInstanceKey]map[string]bool)
	addPrefix := func(k serverInstanceKey, prefix string) bool {
		set := prefixes[k]
		if set == nil {
			set = make(map[string]bool)
			prefixes[k] = set
		}
		if set[prefix] {
			return false
		}
		if len(set) >= 32 {
			return false
		}
		set[prefix] = true
		return true
	}
	// Roots are server instances not mounted onto any other server.
	rootKeys := make([]serverInstanceKey, 0, len(nodes))
	for k, n := range nodes {
		if n.incoming == 0 {
			rootKeys = append(rootKeys, k)
		}
	}
	slices.SortFunc(rootKeys, cmpInstanceKey)
	joinMountPrefix := func(parent, segment string) string {
		if segment == "" {
			return parent
		}
		if parent == "" {
			return segment
		}
		return parent + "_" + segment
	}
	type visitKey struct {
		node   serverInstanceKey
		prefix string
	}
	visited := make(map[visitKey]bool)
	var walk func(node serverInstanceKey, prefix string, depth int, path map[serverInstanceKey]bool)
	walk = func(node serverInstanceKey, prefix string, depth int, path map[serverInstanceKey]bool) {
		info := nodes[node]
		if info == nil || depth > maxPropDepth || visited[visitKey{node, prefix}] {
			return
		}
		visited[visitKey{node, prefix}] = true
		path[node] = true
		defer delete(path, node)
		for _, edge := range info.outgoing {
			if path[edge.child] || depth+1 > maxPropDepth {
				continue
			}
			nextPrefix := joinMountPrefix(prefix, edge.segment)
			addPrefix(edge.child, nextPrefix)
			walk(edge.child, nextPrefix, depth+1, path)
		}
	}
	for _, root := range rootKeys {
		addPrefix(root, "")
		walk(root, "", 0, make(map[serverInstanceKey]bool))
	}
	// Apply each distinct prefix once per owned tool. Servers with no root
	// path (for example pure mount cycles) retain their base names.
	for _, file := range sortedFiles {
		mod := modules[file]
		if mod == nil || len(mod.tools) == 0 {
			continue
		}
		var rewritten []registration
		changed := false
		for _, t := range mod.tools {
			set, mounted := prefixes[t.serverKey]
			if !mounted || len(set) == 0 {
				rewritten = append(rewritten, t)
				continue
			}
			keys := slices.Sorted(maps.Keys(set))
			if t.name == nil {
				rewritten = append(rewritten, t)
				continue
			}
			for _, prefix := range keys {
				nt := t
				nt.gaps = slices.Clone(t.gaps)
				nt.Parameters = slices.Clone(t.Parameters)
				nt.RawInputSchema = slices.Clone(t.RawInputSchema)
				nt.RawOutputSchema = slices.Clone(t.RawOutputSchema)
				if prefix != "" {
					name := prefix + "_" + *t.name
					if !mod.allowExpansion(64 + len(name)) {
						break
					}
					nt.name = new(name)
					nt.Name = name
					changed = true
				}
				rewritten = append(rewritten, nt)
			}
		}
		if changed {
			mod.tools = rewritten
		}
	}
}

func (m *moduleSummary) remapInstanceKey(from, to serverInstanceKey) {
	for i := range m.tools {
		if m.tools[i].listedServer == from {
			m.tools[i].listedServer = to
		}
	}
	for i := range m.listedImports {
		if m.listedImports[i].serverKey == from {
			m.listedImports[i].serverKey = to
		}
	}
	for i := range m.listedExprs {
		if m.listedExprs[i].serverKey == from {
			m.listedExprs[i].serverKey = to
		}
	}
	if d, ok := m.dispatches[from]; ok {
		delete(m.dispatches, from)
		mergeDispatchSummary(m.dispatches, to, d)
	}
	if rd, ok := m.resourceDispatches[from]; ok {
		delete(m.resourceDispatches, from)
		mergeResourceDispatch(m.resourceDispatches, to, rd)
	}
	for i := range m.resources {
		if m.resources[i].listedServer == from {
			m.resources[i].listedServer = to
		}
	}
	for i := range m.prompts {
		if m.prompts[i].listedServer == from {
			m.prompts[i].listedServer = to
		}
	}
	if pd, ok := m.promptDispatches[from]; ok {
		delete(m.promptDispatches, from)
		mergePromptDispatch(m.promptDispatches, to, pd)
	}
}

func (m *moduleSummary) commitProvisionalLow(prov *provisionalLowSummary, inst serverInstanceKey) {
	if prov.dispatch != nil {
		if m.dispatches == nil {
			m.dispatches = make(map[serverInstanceKey]*dispatchSummary)
		}
		mergeDispatchSummary(m.dispatches, inst, prov.dispatch)
	}
	if prov.resourceDispatch != nil {
		if m.resourceDispatches == nil {
			m.resourceDispatches = make(map[serverInstanceKey]*resourceDispatch)
		}
		mergeResourceDispatch(m.resourceDispatches, inst, prov.resourceDispatch)
	}
	if prov.promptDispatch != nil {
		if m.promptDispatches == nil {
			m.promptDispatches = make(map[serverInstanceKey]*promptDispatch)
		}
		mergePromptDispatch(m.promptDispatches, inst, prov.promptDispatch)
	}
	baseTools := len(m.tools)
	if len(prov.tools) > 0 {
		m.materializedTools = true
	}
	for _, t := range prov.tools {
		t.listedServer = inst
		m.tools = append(m.tools, t)
	}
	for _, imp := range prov.listedImports {
		imp.serverKey = inst
		imp.before += baseTools
		m.listedImports = append(m.listedImports, imp)
	}
	for _, le := range prov.listedExprs {
		le.serverKey = inst
		le.before += baseTools
		m.listedExprs = append(m.listedExprs, le)
	}
	for _, lf := range prov.listedFunctions {
		lf.serverKey = inst
		lf.before += baseTools
		lf.provisional = false
		m.listedFunctions = append(m.listedFunctions, lf)
	}
	for _, rf := range prov.listedFunctionResources {
		rf.serverKey = inst
		rf.provisional = false
		m.listedFunctionResources = append(m.listedFunctionResources, rf)
	}
	for _, pr := range prov.pendingReadResources {
		pr.serverKey = inst
		pr.provisional = false
		m.pendingReadResources = append(m.pendingReadResources, pr)
	}
	if len(prov.resources) > 0 {
		m.materializedResources = true
	}
	for _, r := range prov.resources {
		r.listedServer = inst
		m.resources = append(m.resources, r)
	}
	for i := range m.prompts {
		if prov.key != (serverInstanceKey{}) && m.prompts[i].listedServer == prov.key {
			m.prompts[i].listedServer = inst
		}
	}
	m.registrations = append(m.registrations, prov.registrations...)
}

func mergeDispatchSummary(dest map[serverInstanceKey]*dispatchSummary, key serverInstanceKey, src *dispatchSummary) {
	if src == nil {
		return
	}
	cur := dest[key]
	if cur == nil {
		cur = &dispatchSummary{branches: make(map[string]dispatchBranch)}
		dest[key] = cur
	} else if cur.branches == nil {
		cur.branches = make(map[string]dispatchBranch)
	}
	cur.dispatchers += src.dispatchers
	if cur.dispatchers == 1 {
		if src.callRouter != nil {
			cur.callRouter = src.callRouter
		}
		if src.callRef.file != "" || src.callRef.name != "" {
			cur.callRef = src.callRef
		}
	} else if cur.dispatchers > 1 {
		cur.callRouter = nil
		cur.callRef = symbol{}
	}
	for _, name := range slices.Sorted(maps.Keys(src.branches)) {
		b := src.branches[name]
		if _, dup := cur.branches[name]; dup {
			cur.branches[name] = dispatchBranch{}
		} else {
			cur.branches[name] = b
		}
	}
	cur.pendingBranches = append(cur.pendingBranches, src.pendingBranches...)
}

func mergeResourceDispatch(dest map[serverInstanceKey]*resourceDispatch, key serverInstanceKey, src *resourceDispatch) {
	if src == nil {
		return
	}
	cur := dest[key]
	if cur == nil {
		cur = new(resourceDispatch)
		dest[key] = cur
	}
	cur.readers += src.readers
	cur.hasListing = cur.hasListing || src.hasListing
	cur.branches.MergeFrom(&src.branches)
	cur.pendingBranches = append(cur.pendingBranches, src.pendingBranches...)
}

func buildGlobalDispatchMaps(files []string, modules map[string]*moduleSummary) (map[serverInstanceKey]*dispatchSummary, map[serverInstanceKey]*resourceDispatch) {
	dispatches := make(map[serverInstanceKey]*dispatchSummary)
	resources := make(map[serverInstanceKey]*resourceDispatch)
	for _, file := range files {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.dispatches), cmpInstanceKey) {
			mergeDispatchSummary(dispatches, k, mod.dispatches[k])
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.resourceDispatches), cmpInstanceKey) {
			mergeResourceDispatch(resources, k, mod.resourceDispatches[k])
		}
	}
	return dispatches, resources
}

func (m *moduleSummary) pruneCrossFileReaderOnly(globalResources map[serverInstanceKey]*resourceDispatch) bool {
	if len(m.resources) == 0 {
		return false
	}
	var kept []resourceRegistration
	removed := false
	for _, r := range m.resources {
		if r.readerOnly {
			if rd := globalResources[r.listedServer]; rd != nil && rd.hasListing {
				removed = true
				continue
			}
		}
		kept = append(kept, r)
	}
	if removed {
		m.resources = kept
		m.materializedResources = true
	}
	return removed
}

func recomputeLinkedToolIDs(path string, result *Result) {
	if len(result.Tools) == 0 {
		return
	}
	order := make([]int, len(result.Tools))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := result.Tools[a].DeclarationLocation, result.Tools[b].DeclarationLocation
		if la == nil {
			la = result.Tools[a].SourceLocation
		}
		if lb == nil {
			lb = result.Tools[b].SourceLocation
		}
		if la.StartLine != lb.StartLine {
			return cmp.Compare(la.StartLine, lb.StartLine)
		}
		return cmp.Compare(la.StartColumn, lb.StartColumn)
	})
	counts := make(map[string]int)
	unknown := 0
	idMap := make(map[string]string, len(result.Tools))
	prefix := "py:" + path + ":"
	for _, idx := range order {
		t := &result.Tools[idx]
		oldID := t.ToolID
		suffix := strings.TrimPrefix(oldID, prefix)
		var namePtr *string
		var ordinal int
		if t.Name == "" && strings.HasPrefix(suffix, "?") {
			unknown++
			ordinal = unknown
		} else {
			name := t.Name
			namePtr = &name
			counts[name]++
			ordinal = counts[name]
		}
		t.ToolID = model.ToolID(path, namePtr, ordinal)
		if oldID != "" && oldID != t.ToolID {
			idMap[oldID] = t.ToolID
		}
	}
	for i := range result.UnresolvedDescriptions {
		if newID, ok := idMap[result.UnresolvedDescriptions[i].ToolID]; ok {
			result.UnresolvedDescriptions[i].ToolID = newID
		}
	}
	for i := range result.CrossFileHelperCalls {
		if newID, ok := idMap[result.CrossFileHelperCalls[i].ToolID]; ok {
			result.CrossFileHelperCalls[i].ToolID = newID
		}
	}
	for i := range result.Matches {
		if newID, ok := idMap[result.Matches[i].ToolID]; ok {
			result.Matches[i].ToolID = newID
			result.Matches[i].SurfaceID = newID
		}
	}
	for i := range result.StateWrites {
		if newID, ok := idMap[result.StateWrites[i].ToolID]; ok {
			result.StateWrites[i].ToolID = newID
		}
	}
	for i := range result.StateReadsToSink {
		if newID, ok := idMap[result.StateReadsToSink[i].ToolID]; ok {
			result.StateReadsToSink[i].ToolID = newID
		}
	}
	for i := range result.ToolCapabilities {
		if newID, ok := idMap[result.ToolCapabilities[i].ToolID]; ok {
			result.ToolCapabilities[i].ToolID = newID
		}
	}
}

func (m *moduleSummary) resolvePendingConsts(modules map[string]*moduleSummary) {
	m.applyPendingKwargsHelpers(modules)
	m.resolvePendingInstructions(modules)
	m.resolvePendingPrompts(modules)
	for i := range m.tools {
		if m.remaining < 0 {
			return
		}
		t := &m.tools[i]
		if t.pendingName != nil {
			if s := m.evalConstString(modules, t.pendingName); s != nil {
				t.name = s
				t.Name = *s
				t.inheritName = false
			} else {
				m.registrations = append(m.registrations, model.UnresolvedRegistration{
					Path: m.path, Line: t.SourceLocation.StartLine, Reason: "computed_name",
				})
			}
			t.pendingName = nil
		}
		if t.pendingDesc != nil {
			if s := m.evalConstString(modules, t.pendingDesc); s != nil {
				t.DeclaredDescription = s
				t.DescriptionResolved = true
			} else {
				t.gaps = append(t.gaps, "description")
			}
			t.pendingDesc = nil
		}
		if t.pendingTitle != nil {
			if s := m.evalConstString(modules, t.pendingTitle); s != nil {
				t.DeclaredTitle = s
				t.TitleOpaque = false
			} else {
				t.TitleOpaque = true
				t.gaps = append(t.gaps, "title")
			}
			t.pendingTitle = nil
		}
		if t.pendingAnnTitle != nil {
			if s := m.evalConstString(modules, t.pendingAnnTitle); s != nil {
				t.Annotations.Title = s
				t.AnnotationTitleOpaque = false
			} else {
				t.AnnotationTitleOpaque = true
				t.gaps = append(t.gaps, "annotation:title")
			}
			t.pendingAnnTitle = nil
		}
	}

	resChanged := false
	for i := range m.resources {
		if m.remaining < 0 {
			return
		}
		r := &m.resources[i]
		if r.pendingName != nil {
			if s := m.evalConstString(modules, r.pendingName); s != nil {
				r.fact.Name = *s
				resChanged = true
			}
			r.pendingName = nil
		}
		if r.pendingURI != nil {
			if s := m.evalConstString(modules, r.pendingURI); s != nil && *s != "" {
				r.fact.URITemplate = *s
				resChanged = true
			} else {
				m.registrations = append(m.registrations, model.UnresolvedRegistration{
					Path: m.path, Line: r.fact.SourceLocation.StartLine, Reason: "unresolved_resource",
				})
			}
			r.pendingURI = nil
		}
	}
	if m.materializedResources || resChanged {
		m.recomputeResourceIDs()
	}

	// Resolve pending dispatch and resource branches on this module's own maps.
	for _, k := range slices.SortedFunc(maps.Keys(m.dispatches), cmpInstanceKey) {
		ds := m.dispatches[k]
		if len(ds.pendingBranches) == 0 {
			continue
		}
		for _, pb := range ds.pendingBranches {
			name := m.evalConstString(modules, pb.expr)
			if name == nil {
				continue
			}
			if !m.allowExpansion(64 + len(*name)) {
				return
			}
			if ds.branches == nil {
				ds.branches = make(map[string]dispatchBranch)
			}
			if _, dup := ds.branches[*name]; dup {
				ds.branches[*name] = dispatchBranch{}
			} else {
				ds.branches[*name] = dispatchBranch{location: pb.location, body: pb.body}
			}
		}
		ds.pendingBranches = nil
	}
	for _, k := range slices.SortedFunc(maps.Keys(m.resourceDispatches), cmpInstanceKey) {
		rd := m.resourceDispatches[k]
		if len(rd.pendingBranches) == 0 {
			continue
		}
		for _, pb := range rd.pendingBranches {
			name := m.evalConstString(modules, pb.expr)
			if name == nil {
				continue
			}
			if !m.allowExpansion(64 + len(*name)) {
				return
			}
			rd.branches.Add(*name, pb.prefix, pb.location)
		}
		rd.pendingBranches = nil
	}
}

func (m *moduleSummary) resolveDescriptorConsts(modules map[string]*moduleSummary, d *toolDescriptor) toolDescriptor {
	out := *d
	out.gaps = slices.Clone(d.gaps)
	if out.pendingName != nil {
		if s := m.evalConstString(modules, out.pendingName); s != nil {
			out.name = s
			out.nameReason = ""
		} else {
			out.nameReason = "computed_name"
		}
		out.pendingName = nil
	}
	if out.pendingDesc != nil {
		if s := m.evalConstString(modules, out.pendingDesc); s != nil {
			out.declaredDescription = s
			out.descriptionResolved = true
		} else {
			out.gaps = append(out.gaps, "description")
		}
		out.pendingDesc = nil
	}
	if out.pendingTitle != nil {
		if s := m.evalConstString(modules, out.pendingTitle); s != nil {
			out.declaredTitle = s
			out.titleOpaque = false
		} else {
			out.titleOpaque = true
			out.gaps = append(out.gaps, "title")
		}
		out.pendingTitle = nil
	}
	if out.pendingAnnTitle != nil {
		if s := m.evalConstString(modules, out.pendingAnnTitle); s != nil {
			out.annotations.Title = s
			out.annotationTitleOpaque = false
		} else {
			out.annotationTitleOpaque = true
			out.gaps = append(out.gaps, "annotation:title")
		}
		out.pendingAnnTitle = nil
	}
	return out
}

func (m *moduleSummary) recomputeResourceIDs() {
	if len(m.resources) == 0 {
		return
	}
	// Remove reader-only placeholder entries if a listing exists on the same server.
	var ids facts.ResourceIDs
	for i := range m.resources {
		r := &m.resources[i]
		var namePtr, uriPtr *string
		if r.fact.Name != "" {
			name := r.fact.Name
			namePtr = &name
		}
		if r.fact.URITemplate != "" {
			uri := r.fact.URITemplate
			uriPtr = &uri
		}
		paramTypes := r.fact.ParameterTypes
		rebuilt := ids.New(model.LangPython, m.path, namePtr, uriPtr, r.fact.SourceLocation, r.listed != nil || r.listedServer != (serverInstanceKey{}))
		rebuilt.ParameterTypes = paramTypes
		r.fact = rebuilt
	}
}
