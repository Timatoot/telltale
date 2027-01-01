package python

import (
	"encoding/json"
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxStaticListItems = 128
	maxRouterDepth     = 4
)

// --- Cross-File Tool Lists (for @server.list_tools()) ---

type toolListExprKind uint8

const (
	toolListItem toolListExprKind = iota
	toolListImport
	toolListSeq
	toolListConcat
	toolListManifest
	toolListHelperCall
	toolListClassRegistry
)

type classToolFieldRef struct {
	present bool
	method  bool
	name    string
}

type classToolTemplate struct {
	loopVar            string
	name               classToolFieldRef
	description        classToolFieldRef
	descriptionLiteral *string
	schemaPresent      bool
	schemaRef          classToolFieldRef
	schemaDynamic      bool
	location           model.Location
	metadataBytes      int
}

type toolListElem struct {
	spread   bool
	expr     *toolListExpr
	opaque   bool
	location model.Location
}

type toolListExpr struct {
	kind          toolListExprKind
	desc          *toolDescriptor
	ref           symbol
	manifestTools []*toolDescriptor
	elements      []toolListElem
	left          *toolListExpr
	right         *toolListExpr
	registry      *handlerMapExpr
	template      *classToolTemplate
	opaque        bool
	location      model.Location
}

type listedExprImport struct {
	expr          *toolListExpr
	location      *model.Location
	serverKey     serverInstanceKey
	provisional   bool
	loop          bool
	before        int
	manualJSONRPC bool
}

type listedFunctionImport struct {
	localFn     *functionSummary
	ref         symbol
	location    *model.Location
	serverKey   serverInstanceKey
	provisional bool
	loop        bool
	before      int
}

// --- Static Handler Lookup Tables (HANDLERS = {"audit": handle_audit}) ---

type handlerMapEntry struct {
	key        string
	keyExpr    *constExpr
	localFnID  uint64
	localFn    *functionSummary
	imported   symbol
	hasHandler bool
	classRef   classRef
	hasClass   bool
	spread     *handlerMapExpr
	opaque     bool
}

type handlerMapExpr struct {
	isImport bool
	ref      symbol
	entries  []handlerMapEntry
}

// --- Dispatch Routers (delegated functions & lookup tables) ---

type paramBranchEntry struct {
	paramPos int // 1-based formal param pos (excluding self)
	name     *string
	expr     *constExpr
	prefix   bool
	location *model.Location
}

type pyTableDispatch struct {
	keyParamPos    int // 1-based formal param pos of name
	argsParamPos   int // 1-based formal param pos of arguments (0 if none)
	targetArgPos   int // 1-based arg pos in target handler receiving arguments (0 if **kwargs)
	isKwargsUnpack bool
	method         string
	tableExpr      *handlerMapExpr
}

type pyParamForward struct {
	fromPos int
	toPos   int
	toKw    string
}

type pyRouterDelegate struct {
	localFnID uint64
	localFn   *functionSummary
	imported  symbol
	forwards  []pyParamForward
}

type routerSummary struct {
	paramNames      []string
	branches        []paramBranchEntry
	tableDispatches []pyTableDispatch
	delegates       []pyRouterDelegate
}

type pyDispatchLookup struct {
	bodyID      uintptr
	keyParamPos int
	tableExpr   *handlerMapExpr
}

// --- Static-Array Loop Unrolling (for t in TOOLS: / for name, fn in TOOL_MAP.items():) ---

type loopSpecItem struct {
	name           *string
	nameExpr       *constExpr
	desc           *string
	descExpr       *constExpr
	descPresent    bool
	descUnresolved bool
	title          *string
	titleExpr      *constExpr
	titleOpaque    bool
	annotations    model.Annotations
	hasAnnotations bool
	annTitleExpr   *constExpr
	annTitleOpaque bool
	gaps           []string
	localFnID      uint64
	localFn        *functionSummary
	imported       symbol
	hasHandler     bool
	metadataBytes  int
}

type loopCollectionKind uint8

const (
	loopCollItems loopCollectionKind = iota
	loopCollImport
	loopCollSeq
	loopCollConcat
)

type loopCollElem struct {
	spread bool
	expr   *loopCollectionExpr
	item   *loopSpecItem
	opaque bool
}

type loopCollectionExpr struct {
	kind     loopCollectionKind
	ref      symbol
	elements []loopCollElem
	left     *loopCollectionExpr
	right    *loopCollectionExpr
	opaque   bool
}

type pyLoopField uint8

const (
	pyLoopFieldNone pyLoopField = iota
	pyLoopFieldName
	pyLoopFieldFn
	pyLoopFieldDesc
	pyLoopFieldTitle
	pyLoopFieldAnnotations
)

type staticLoopCtx struct {
	isItems  bool // true for TOOL_MAP.items()
	mapExpr  *handlerMapExpr
	collExpr *loopCollectionExpr
	itemVar  string // single var: `for tool in TOOLS:`
	nameVar  string // pair unpack: `for name, fn in ...:`
	fnVar    string
}

// moduleListExpr is a CST-free description of an immutable list/tuple of
// intra-repo module files, or a reference to another module's exported list.
type moduleListExpr struct {
	refs      []string
	importRef symbol
	imported  bool
}

type moduleLoopCtx struct {
	varName string
	list    *moduleListExpr
}

type staticKeyDictExpr struct {
	keys     []string
	imported bool
	ref      symbol
	overCap  bool
	invalid  bool
	unstable bool
}

type keyDictLoopCtx struct {
	varName string
	keys    *staticKeyDictExpr
}

type pendingDictKeyLoop struct {
	keys             *staticKeyDictExpr
	helper           summaryRef
	keyArgPos        int
	keyArgKeyword    string
	serverArgPos     int
	serverArgKeyword string
}

type dictKeyCallArg struct {
	keyword         string
	pos             int
	litKey          *string
	hasServer       bool
	serverConcrete  bool
	serverOrigin    serverOrigin
	resolvedMatched bool
	resolvedOwner   serverInstanceKey
	resolvedAmbig   bool
}

type pendingDictKeyCall struct {
	site     model.Location
	helper   summaryRef
	args     []dictKeyCallArg
	hasSplat bool
	loop     bool
	sdkLine  int
}

type dictKeyHandlerLeaf struct {
	ref symbol
}

type dictKeyHandlerTemplate struct {
	leaf      *dictKeyHandlerLeaf
	condKey   string
	whenTrue  *dictKeyHandlerTemplate
	whenFalse *dictKeyHandlerTemplate
}

type kwargsFieldSpec struct {
	present bool
	none    bool
	expr    *constExpr
	dynamic bool
}

type dictKeyLoopSummary struct {
	serverParam        string
	serverParamPos     int
	nameParam          string
	nameParamPos       int
	handler            *dictKeyHandlerTemplate
	desc               kwargsFieldSpec
	title              kwargsFieldSpec
	annotations        *kwargsAnnotationSummary
	annotationsDynamic bool
}

type pendingLoopReg struct {
	site       model.Location
	serverKey  serverInstanceKey
	isItems    bool
	mapExpr    *handlerMapExpr
	collExpr   *loopCollectionExpr
	useName    bool
	useDesc    bool
	useTitle   bool
	useAnn     bool
	inheritDoc bool
	dictKey    *pendingDictKeyLoop
}

type deferredLoopReg struct {
	origin      serverOrigin
	fallbackGap string
	loop        pendingLoopReg
}

func isDispatchContainer(container *sitter.Node, fnBodyID uintptr) bool {
	if container == nil {
		return false
	}
	if container.Id() == fnBodyID {
		return true
	}
	if container.Kind() == "block" {
		tryStmt := container.Parent()
		if tryStmt != nil && tryStmt.Kind() == "try_statement" &&
			tryStmt.ChildByFieldName("body") != nil && tryStmt.ChildByFieldName("body").Id() == container.Id() &&
			tryStmt.Parent() != nil && tryStmt.Parent().Id() == fnBodyID {
			return true
		}
	}
	return false
}

func (f *sourceFile) isTopLevelRouterStmt(stmt *sitter.Node, fnBodyID uintptr, allowIfGuard bool) bool {
	if stmt == nil || fnBodyID == 0 {
		return false
	}
	cur := stmt.Parent()
	for depth := 0; depth < 8 && cur != nil; depth++ {
		switch cur.Kind() {
		case "await", "parenthesized_expression":
			cur = cur.Parent()
		case "assignment":
			cur = cur.Parent()
		case "return_statement", "expression_statement":
			parent := cur.Parent()
			if isDispatchContainer(parent, fnBodyID) {
				return true
			}
			if allowIfGuard && parent != nil && parent.Kind() == "block" {
				ifStmt := parent.Parent()
				if ifStmt != nil && (ifStmt.Kind() == "if_statement" || ifStmt.Kind() == "elif_clause") {
					// Exclude literal equality branches (`if name == "foo":`) so table dispatch
					// only applies to null/membership guards (`if fn:`, `if fn is not None:`, `if name in HANDLERS:`).
					cond := ifStmt.ChildByFieldName("condition")
					if cond != nil && cond.Kind() == "comparison_operator" && cond.ChildCount() == 3 && cond.Child(1).Kind() == "==" {
						return false
					}
					ifParent := ifStmt.Parent()
					if ifStmt.Kind() == "elif_clause" && ifParent != nil {
						ifParent = ifParent.Parent()
					}
					return isDispatchContainer(ifParent, fnBodyID)
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// --- Tool List Expression Builder & Evaluator ---

func (f *sourceFile) isSimpleInlineListReturn(seq *sitter.Node, env *scope) bool {
	if seq == nil || (seq.Kind() != "list" && seq.Kind() != "tuple" && seq.Kind() != "expression_list") {
		return false
	}
	for entry := range children(seq) {
		if entry.Kind() == "list_splat" {
			return false
		}
		if entry.Kind() == "identifier" {
			if b := f.lookupListing(env, f.text(entry)); b.toolList != nil {
				return false
			}
		}
	}
	return true
}

func (f *sourceFile) buildToolListExpr(n *sitter.Node, env *scope, depth int) *toolListExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	loc := *f.location(n)
	switch n.Kind() {
	case "call":
		if desc := f.parseToolCall(n, env); desc != nil {
			if !f.allowExpansion(desc.metadataBytes) {
				return nil
			}
			return &toolListExpr{kind: toolListItem, desc: desc, location: loc}
		}
		if data, ok := f.parseJSONManifestLoad(n, env); ok {
			return f.manifestDataExpr(data, loc)
		}
		if sym, ok := f.toolListHelperSymbol(n, env); ok {
			if !f.allowExpansion(32 + len(sym.file) + len(sym.name)) {
				return nil
			}
			return &toolListExpr{kind: toolListHelperCall, ref: sym, location: loc}
		}
		return nil
	case "dictionary":
		if desc := f.descriptorFromManifestDict(n, env); desc != nil {
			if !f.allowExpansion(desc.metadataBytes) {
				return nil
			}
			return &toolListExpr{kind: toolListItem, desc: desc, location: loc}
		}
		return nil
	case "subscript":
		if key := f.metadataLiteral(n.ChildByFieldName("subscript"), env); key != nil && *key == "tools" {
			base := f.buildToolListExpr(n.ChildByFieldName("value"), env, depth+1)
			if base != nil {
				return base
			}
		}
		return nil
	case "identifier":
		b := f.lookupListing(env, f.text(n))
		if b.tool != nil {
			return &toolListExpr{kind: toolListItem, desc: b.tool, location: loc}
		}
		if b.toolList != nil {
			return b.toolList
		}
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &toolListExpr{kind: toolListImport, ref: b.imported, location: loc}
		}
		return nil
	case "attribute":
		b := f.listedBinding(n, env)
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &toolListExpr{kind: toolListImport, ref: b.imported, location: loc}
		}
		return nil
	case "list_comprehension":
		return f.buildClassRegistryComprehension(n, env)
	case "list", "tuple", "expression_list":
		var elems []toolListElem
		for child := range children(n) {
			if f.remaining < 0 {
				return nil
			}
			if len(elems) >= maxStaticListItems {
				return &toolListExpr{kind: toolListSeq, opaque: true, location: loc}
			}
			elLoc := *f.location(child)
			if child.Kind() == "list_splat" {
				sub := f.buildToolListExpr(firstChild(child), env, depth+1)
				if sub == nil {
					elems = append(elems, toolListElem{spread: true, opaque: true, location: elLoc})
				} else {
					elems = append(elems, toolListElem{spread: true, expr: sub, location: elLoc})
				}
				continue
			}
			sub := f.buildToolListExpr(child, env, depth+1)
			if sub == nil {
				elems = append(elems, toolListElem{opaque: true, location: elLoc})
			} else {
				elems = append(elems, toolListElem{expr: sub, location: elLoc})
			}
		}
		if !f.allowExpansion(32 + len(elems)*16) {
			return nil
		}
		return &toolListExpr{kind: toolListSeq, elements: elems, location: loc}
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || f.text(op) != "+" {
			return nil
		}
		left := f.buildToolListExpr(n.ChildByFieldName("left"), env, depth+1)
		right := f.buildToolListExpr(n.ChildByFieldName("right"), env, depth+1)
		if left == nil || right == nil {
			return nil
		}
		if !f.allowExpansion(32) {
			return nil
		}
		return &toolListExpr{kind: toolListConcat, left: left, right: right, location: loc}
	}
	return nil
}

type evalPyToolItem struct {
	desc     *toolDescriptor
	location model.Location
}

func (f *moduleSummary) evalToolList(modules map[string]*moduleSummary, expr *toolListExpr, stack []symbol, depth, helperDepth int, out *[]evalPyToolItem, failed *[]model.Location, requireSeq bool) (ok bool, overCap bool) {
	if !f.allowExpansion(16) || depth > 16 || expr == nil {
		return false, false
	}
	if expr.opaque {
		return false, true
	}
	switch expr.kind {
	case toolListItem:
		if requireSeq || expr.desc == nil {
			return false, false
		}
		if len(*out) >= maxStaticListItems {
			return false, true
		}
		*out = append(*out, evalPyToolItem{desc: expr.desc, location: expr.location})
		return true, false
	case toolListManifest:
		if len(expr.manifestTools) == 0 {
			return false, false
		}
		for _, desc := range expr.manifestTools {
			if f.remaining < 0 {
				return false, false
			}
			if desc == nil {
				return false, false
			}
			if len(*out) >= maxStaticListItems {
				return false, true
			}
			*out = append(*out, evalPyToolItem{desc: desc, location: expr.location})
		}
		return true, false
	case toolListHelperCall:
		if helperDepth >= maxReExports || len(stack) >= maxReExports+1 || expr.ref.file == "" || expr.ref.name == "" || slices.Contains(stack, expr.ref) {
			return false, false
		}
		mod := modules[expr.ref.file]
		if mod == nil || !f.allowExpansion(16+len(expr.ref.name)) {
			return false, false
		}
		var fn *functionSummary
		if e, ok := mod.exports[expr.ref.name]; ok && !e.unstable {
			fn = e.fn
		}
		if fn == nil {
			fn = mod.localFunctions[expr.ref.name]
		}
		if fn == nil || len(fn.listings) == 0 {
			return false, false
		}
		nextStack := append(slices.Clone(stack), expr.ref)
		allOK := true
		for _, list := range fn.listings {
			if f.remaining < 0 || mod.remaining < 0 {
				return false, false
			}
			lok, lOver := mod.evalToolList(modules, list, nextStack, depth+1, helperDepth+1, out, failed, requireSeq)
			if lOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !lok {
				allOK = false
			}
		}
		return allOK, false
	case toolListImport:
		if len(stack) >= maxReExports+1 || slices.Contains(stack, expr.ref) {
			return false, false
		}
		stack = append(stack, expr.ref)
		mod := modules[expr.ref.file]
		if mod == nil {
			return false, false
		}
		e, exists := mod.exports[expr.ref.name]
		if !exists || e.unstable {
			return false, false
		}
		if e.ref.file != "" {
			return f.evalToolList(modules, &toolListExpr{kind: toolListImport, ref: e.ref, location: expr.location}, stack, depth+1, helperDepth, out, failed, requireSeq)
		}
		if e.tool != nil {
			if requireSeq {
				return false, false
			}
			if len(*out) >= maxStaticListItems {
				return false, true
			}
			*out = append(*out, evalPyToolItem{desc: e.tool, location: expr.location})
			return true, false
		}
		if e.toolList != nil {
			return f.evalToolList(modules, e.toolList, stack, depth+1, helperDepth, out, failed, requireSeq)
		}
		return false, false
	case toolListSeq:
		allOK := true
		for _, el := range expr.elements {
			if f.remaining < 0 {
				return false, false
			}
			if el.opaque || el.expr == nil {
				allOK = false
				if failed != nil {
					*failed = append(*failed, el.location)
				}
				continue
			}
			before := len(*out)
			eok, eOver := f.evalToolList(modules, el.expr, stack, depth+1, helperDepth, out, failed, el.spread)
			if eOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !eok {
				allOK = false
				if failed != nil {
					*failed = append(*failed, el.location)
				}
			} else if !el.spread && len(*out) == before+1 && el.location.Path != "" {
				(*out)[before].location = el.location
			}
		}
		return allOK, false
	case toolListConcat:
		lok, lOver := f.evalToolList(modules, expr.left, stack, depth+1, helperDepth, out, failed, true)
		if lOver || len(*out) > maxStaticListItems {
			return false, true
		}
		if !lok {
			return false, false
		}
		rok, rOver := f.evalToolList(modules, expr.right, stack, depth+1, helperDepth, out, failed, true)
		if rOver || len(*out) > maxStaticListItems {
			return false, true
		}
		return rok, false
	case toolListClassRegistry:
		return f.evalClassRegistryToolList(modules, expr, out, failed)
	default:
		return false, false
	}
}

func (f *sourceFile) classRegistryValuesExpr(n *sitter.Node, env *scope) *handlerMapExpr {
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "call" {
		return nil
	}
	fn := n.ChildByFieldName("function")
	if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "values" {
		return nil
	}
	if firstChild(n.ChildByFieldName("arguments")) != nil {
		return nil
	}
	return f.buildHandlerMapExpr(fn.ChildByFieldName("object"), env, 0)
}

func (f *sourceFile) classToolFieldRef(expr *sitter.Node, loopVar string) classToolFieldRef {
	for d := 0; expr != nil && expr.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		expr = firstChild(expr)
	}
	if expr == nil || loopVar == "" {
		return classToolFieldRef{}
	}
	switch expr.Kind() {
	case "attribute":
		obj := expr.ChildByFieldName("object")
		if obj != nil && obj.Kind() == "identifier" && f.text(obj) == loopVar {
			return classToolFieldRef{present: true, name: f.text(expr.ChildByFieldName("attribute"))}
		}
	case "call":
		fn := expr.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" {
			return classToolFieldRef{}
		}
		obj := fn.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" || f.text(obj) != loopVar {
			return classToolFieldRef{}
		}
		if firstChild(expr.ChildByFieldName("arguments")) != nil {
			return classToolFieldRef{}
		}
		return classToolFieldRef{present: true, method: true, name: f.text(fn.ChildByFieldName("attribute"))}
	}
	return classToolFieldRef{}
}

func (f *sourceFile) parseClassToolTemplate(call *sitter.Node, loopVar string, env *scope) *classToolTemplate {
	if call == nil || call.Kind() != "call" || loopVar == "" || env == nil {
		return nil
	}
	if env.resolve(f.text(call.ChildByFieldName("function"))) != "mcp.types.Tool" {
		return nil
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	tpl := &classToolTemplate{loopVar: loopVar, location: *f.location(call)}
	sawKeyword := false
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			return nil
		}
		sawKeyword = true
		key := f.text(arg.ChildByFieldName("name"))
		val := arg.ChildByFieldName("value")
		if val == nil {
			return nil
		}
		switch key {
		case "name":
			ref := f.classToolFieldRef(val, loopVar)
			if !ref.present {
				return nil
			}
			tpl.name = ref
		case "description":
			if val.Kind() == "none" {
				tpl.description = classToolFieldRef{}
				continue
			}
			if ref := f.classToolFieldRef(val, loopVar); ref.present {
				tpl.description = ref
			} else if lit := f.metadataLiteral(val, env); lit != nil {
				tpl.descriptionLiteral = lit
			} else {
				tpl.description = classToolFieldRef{present: true}
			}
		case "inputSchema":
			if val.Kind() == "none" {
				tpl.schemaPresent = false
				continue
			}
			tpl.schemaPresent = true
			if ref := f.classToolFieldRef(val, loopVar); ref.present {
				tpl.schemaRef = ref
			} else {
				tpl.schemaDynamic = true
			}
		}
	}
	if !sawKeyword {
		return nil
	}
	tpl.metadataBytes = 128 + 2*len(loopVar) + len(tpl.name.name) + len(tpl.description.name)
	if tpl.descriptionLiteral != nil {
		tpl.metadataBytes += len(*tpl.descriptionLiteral)
	}
	if !f.allowExpansion(tpl.metadataBytes) {
		return nil
	}
	return tpl
}

func (f *sourceFile) buildClassRegistryComprehension(n *sitter.Node, env *scope) *toolListExpr {
	if n == nil || n.Kind() != "list_comprehension" || f.remaining < 0 {
		return nil
	}
	body := n.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	var forClause *sitter.Node
	for child := range children(n) {
		switch child.Kind() {
		case "for_in_clause":
			if forClause != nil {
				return nil
			}
			forClause = child
		case "if_clause":
			return nil
		}
	}
	if forClause == nil {
		return nil
	}
	left := forClause.ChildByFieldName("left")
	right := forClause.ChildByFieldName("right")
	if left == nil || left.Kind() != "identifier" || right == nil {
		return nil
	}
	loopVar := f.text(left)
	registry := f.classRegistryValuesExpr(right, env)
	if registry == nil {
		return nil
	}
	tpl := f.parseClassToolTemplate(body, loopVar, env)
	if tpl == nil {
		return nil
	}
	return &toolListExpr{kind: toolListClassRegistry, registry: registry, template: tpl, location: *f.location(n)}
}

func (f *sourceFile) recordClassRegistryAppendLoop(forNode *sitter.Node, env *scope, state walkState) {
	if forNode == nil || forNode.Kind() != "for_statement" {
		return
	}
	left := forNode.ChildByFieldName("left")
	right := forNode.ChildByFieldName("right")
	if left == nil || left.Kind() != "identifier" || right == nil {
		return
	}
	loopVar := f.text(left)
	registry := f.classRegistryValuesExpr(right, env)
	if registry == nil {
		return
	}
	body := forNode.ChildByFieldName("body")
	if body == nil {
		return
	}
	targetVar := ""
	var tpl *classToolTemplate
	count := 0
	var scan func(*sitter.Node, int) bool
	scan = func(n *sitter.Node, depth int) bool {
		if n == nil || depth > 16 {
			return true
		}
		switch n.Kind() {
		case "function_definition", "class_definition", "lambda":
			return true
		}
		if n.Kind() == "call" {
			fn := n.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "append" {
				obj := fn.ChildByFieldName("object")
				if obj != nil && obj.Kind() == "identifier" {
					args := n.ChildByFieldName("arguments")
					var vals []*sitter.Node
					for arg := range children(args) {
						if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
							return false
						}
						vals = append(vals, arg)
					}
					if len(vals) == 1 {
						if parsed := f.parseClassToolTemplate(vals[0], loopVar, env); parsed != nil {
							count++
							if count > 1 {
								return false
							}
							targetVar = f.text(obj)
							tpl = parsed
						}
					}
				}
			}
		}
		for child := range children(n) {
			if !scan(child, depth+1) {
				return false
			}
		}
		return true
	}
	if !scan(body, 0) || count != 1 || tpl == nil || targetVar == "" {
		return
	}
	if !f.allowExpansion(32 + tpl.metadataBytes) {
		return
	}
	expr := &toolListExpr{kind: toolListClassRegistry, registry: registry, template: tpl, location: *f.location(forNode)}
	if f.lowListBuilds[state.low.body] == nil {
		f.lowListBuilds[state.low.body] = make(map[string]*toolListExpr)
	}
	if existing := f.lowListBuilds[state.low.body][targetVar]; existing != nil {
		delete(f.lowListBuilds[state.low.body], targetVar)
		return
	}
	f.lowListBuilds[state.low.body][targetVar] = expr
}

func (f *moduleSummary) evalClassRegistryToolList(modules map[string]*moduleSummary, expr *toolListExpr, out *[]evalPyToolItem, failed *[]model.Location) (bool, bool) {
	if expr == nil || expr.registry == nil || expr.template == nil || !f.allowExpansion(16) {
		return false, false
	}
	entries, ok := f.evalHandlerMap(modules, expr.registry, nil, 0)
	if !ok {
		if failed != nil {
			*failed = append(*failed, expr.location)
		}
		return false, false
	}
	if len(entries) > maxStaticListItems {
		return false, true
	}
	for _, key := range slices.Sorted(maps.Keys(entries)) {
		if f.remaining < 0 {
			return false, false
		}
		entry := entries[key]
		if entry.ambiguous || entry.class == nil {
			if failed != nil {
				*failed = append(*failed, expr.location)
			}
			return false, false
		}
		desc, ok := f.classRegistryToolDescriptor(modules, entry.class, key, expr.template)
		if !ok {
			if failed != nil {
				*failed = append(*failed, expr.location)
			}
			return false, false
		}
		if len(*out) >= maxStaticListItems {
			return false, true
		}
		*out = append(*out, evalPyToolItem{desc: desc, location: expr.template.location})
	}
	return true, false
}

func resolveClassDescription(modules map[string]*moduleSummary, ref classRef, field classToolFieldRef) (string, bool) {
	if field.name == "" {
		return "", false
	}
	if v, ok := resolveClassStringMember(modules, ref, field.name, field.method, 0, nil); ok {
		return v, true
	}
	if field.method {
		return resolveClassStringMember(modules, ref, "description", false, 0, nil)
	}
	if v, ok := resolveClassStringMember(modules, ref, "get_description", true, 0, nil); ok {
		return v, true
	}
	return resolveClassStringMember(modules, ref, field.name, true, 0, nil)
}

func (f *moduleSummary) classRegistryToolDescriptor(modules map[string]*moduleSummary, cls *classSummary, key string, tpl *classToolTemplate) (*toolDescriptor, bool) {
	if cls == nil || tpl == nil {
		return nil, false
	}
	ref := classRef{local: cls}
	if !classInheritanceValid(modules, ref, 0, nil) {
		return nil, false
	}
	nameStr := ""
	nameFound := false
	if tpl.name.present && tpl.name.name != "" {
		if v, ok := resolveClassStringMember(modules, ref, tpl.name.name, tpl.name.method, 0, nil); ok {
			nameStr, nameFound = v, true
		} else if !tpl.name.method {
			if v, ok := resolveClassStringMember(modules, ref, tpl.name.name, true, 0, nil); ok {
				nameStr, nameFound = v, true
			}
		}
	}
	if !nameFound && nameStr == "" {
		if v, ok := resolveClassStringMember(modules, ref, "get_name", true, 0, nil); ok {
			nameStr, nameFound = v, true
		} else if v, ok := resolveClassStringMember(modules, ref, "name", false, 0, nil); ok {
			nameStr, nameFound = v, true
		}
	}
	if !nameFound || nameStr == "" {
		nameStr = key
	}
	var declaredDescription *string
	descriptionResolved := true
	var gaps []string
	if tpl.description.present {
		if desc, ok := resolveClassDescription(modules, ref, tpl.description); ok {
			declaredDescription = &desc
		} else {
			descriptionResolved = false
			gaps = append(gaps, "description")
		}
	} else if tpl.descriptionLiteral != nil {
		declaredDescription = tpl.descriptionLiteral
	}
	parametersIncomplete := false
	var parameters []model.Parameter
	var rawInputSchema json.RawMessage
	schemaGap := false
	if tpl.schemaPresent {
		if tpl.schemaDynamic || tpl.schemaRef.name == "" {
			parametersIncomplete = true
			schemaGap = true
		} else if schema, ok := resolveClassSchema(modules, ref, tpl.schemaRef.name, 0, nil); ok {
			parameters = slices.Clone(schema.parameters)
			parametersIncomplete = schema.parametersIncomplete
			rawInputSchema = schema.rawInputSchema
			gaps = append(gaps, schema.gaps...)
			schemaGap = parametersIncomplete
		} else if schema, ok := resolveClassSchema(modules, ref, "get_input_schema", 0, nil); ok {
			parameters = slices.Clone(schema.parameters)
			parametersIncomplete = schema.parametersIncomplete
			rawInputSchema = schema.rawInputSchema
			gaps = append(gaps, schema.gaps...)
			schemaGap = parametersIncomplete
		} else {
			parametersIncomplete = true
			schemaGap = true
		}
	} else {
		parametersIncomplete = true
		schemaGap = true
	}
	loc := tpl.location
	d := &toolDescriptor{
		name:                 &nameStr,
		declaredDescription:  declaredDescription,
		descriptionResolved:  descriptionResolved,
		parameters:           parameters,
		parametersIncomplete: parametersIncomplete,
		rawInputSchema:       rawInputSchema,
		gaps:                 gaps,
		schemaGap:            schemaGap,
		location:             &loc,
	}
	d.metadataBytes = len(nameStr) + len(loc.Path) + 64
	if declaredDescription != nil {
		d.metadataBytes += len(*declaredDescription)
	}
	for _, p := range parameters {
		d.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			d.metadataBytes += len(*p.Description)
		}
	}
	for _, gap := range gaps {
		d.metadataBytes += 16 + len(gap)
	}
	if !f.allowExpansion(d.metadataBytes) {
		return nil, false
	}
	return d, true
}

// --- Static Handler Lookup Table Builder & Evaluator ---

func (f *sourceFile) resolveHandlerRef(n *sitter.Node, env *scope) (uint64, symbol, bool) {
	if n == nil {
		return 0, symbol{}, false
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return 0, symbol{}, false
	}
	fn, imp := f.handler(n, env)
	if fn != nil {
		return fn.id, symbol{}, true
	}
	if imp.file != "" && imp.name != "" {
		return 0, imp, true
	}
	// Forward reference to a module-level def declared later in the same file.
	if n.Kind() == "identifier" {
		name := f.text(n)
		if !f.unstable[name] {
			// Check if declared at module scope (in global writes map as not reassigned).
			for s := env; s != nil; s = s.parent {
				if s.parent == nil {
					if reassigned, ok := s.writes[name]; ok && !reassigned {
						return 0, symbol{file: f.path, name: name}, true
					}
				} else if _, local := s.names[name]; local {
					break
				}
			}
		}
	}
	return 0, symbol{}, false
}

func (f *sourceFile) buildHandlerMapExpr(n *sitter.Node, env *scope, depth int) *handlerMapExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "identifier":
		b := f.lookupListing(env, f.text(n))
		if b.handlerMap != nil {
			return b.handlerMap
		}
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &handlerMapExpr{isImport: true, ref: b.imported}
		}
		return nil
	case "attribute":
		b := f.listedBinding(n, env)
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &handlerMapExpr{isImport: true, ref: b.imported}
		}
		return nil
	case "dictionary":
		var entries []handlerMapEntry
		hasAnyHandler := false
		for item := range children(n) {
			if f.remaining < 0 {
				return nil
			}
			if len(entries) >= maxStaticListItems {
				return nil
			}
			if item.Kind() == "dictionary_splat" {
				sub := f.buildHandlerMapExpr(firstChild(item), env, depth+1)
				if sub == nil {
					entries = append(entries, handlerMapEntry{opaque: true})
				} else {
					entries = append(entries, handlerMapEntry{spread: sub})
					hasAnyHandler = true
				}
				continue
			}
			if item.Kind() != "pair" {
				entries = append(entries, handlerMapEntry{opaque: true})
				continue
			}
			kNode := item.ChildByFieldName("key")
			vNode := item.ChildByFieldName("value")
			var entry handlerMapEntry
			if s := f.metadataLiteral(kNode, env); s != nil {
				entry.key = *s
			} else if ce := f.buildConstExpr(kNode, env); ce != nil {
				entry.keyExpr = ce
			} else {
				entries = append(entries, handlerMapEntry{opaque: true})
				continue
			}
			if fnID, imp, ok := f.resolveHandlerRef(vNode, env); ok {
				entry.localFnID = fnID
				entry.imported = imp
				entry.hasHandler = true
				hasAnyHandler = true
			} else if inst := f.classInstanceValue(vNode, env); inst.local != nil || inst.imported.file != "" {
				entry.classRef = inst
				entry.hasClass = true
				hasAnyHandler = true
			}
			entries = append(entries, entry)
		}
		if len(entries) == 0 || !hasAnyHandler {
			return nil
		}
		if !f.allowExpansion(32 + len(entries)*24) {
			return nil
		}
		return &handlerMapExpr{entries: entries}
	}
	return nil
}

type evalPyHandlerEntry struct {
	fn        *functionSummary
	class     *classSummary
	ambiguous bool
}

func (f *moduleSummary) evalHandlerMap(modules map[string]*moduleSummary, expr *handlerMapExpr, stack []symbol, depth int) (map[string]evalPyHandlerEntry, bool) {
	if !f.allowExpansion(16) || depth > 16 || expr == nil {
		return nil, false
	}
	if expr.isImport {
		if len(stack) >= maxReExports+1 || slices.Contains(stack, expr.ref) {
			return nil, false
		}
		stack = append(stack, expr.ref)
		mod := modules[expr.ref.file]
		if mod == nil {
			return nil, false
		}
		e, exists := mod.exports[expr.ref.name]
		if !exists || e.unstable {
			return nil, false
		}
		if e.ref.file != "" {
			return f.evalHandlerMap(modules, &handlerMapExpr{isImport: true, ref: e.ref}, stack, depth+1)
		}
		if e.handlerMap != nil {
			return f.evalHandlerMap(modules, e.handlerMap, stack, depth+1)
		}
		return nil, false
	}
	out := make(map[string]evalPyHandlerEntry, len(expr.entries))
	put := func(k string, entry evalPyHandlerEntry) {
		if _, dup := out[k]; dup {
			out[k] = evalPyHandlerEntry{ambiguous: true}
			return
		}
		out[k] = entry
	}
	for _, entry := range expr.entries {
		if f.remaining < 0 {
			return nil, false
		}
		if entry.opaque {
			return nil, false
		}
		if entry.spread != nil {
			sub, ok := f.evalHandlerMap(modules, entry.spread, stack, depth+1)
			if !ok {
				return nil, false
			}
			for _, sk := range slices.Sorted(maps.Keys(sub)) {
				put(sk, sub[sk])
			}
			continue
		}
		key := entry.key
		if entry.keyExpr != nil {
			s := f.evalConstString(modules, entry.keyExpr)
			if s == nil {
				return nil, false
			}
			key = *s
		}
		if entry.hasClass {
			cls := entry.classRef.local
			if cls == nil && entry.classRef.imported.file != "" {
				cls = resolveExportedClass(modules, entry.classRef.imported)
			}
			if cls == nil {
				put(key, evalPyHandlerEntry{ambiguous: true})
				continue
			}
			put(key, evalPyHandlerEntry{class: cls})
			continue
		}
		if !entry.hasHandler {
			put(key, evalPyHandlerEntry{ambiguous: true})
			continue
		}
		fn := entry.localFn
		if fn == nil && entry.imported.file != "" {
			fn = resolveHandler(modules, entry.imported)
		}
		if fn == nil {
			put(key, evalPyHandlerEntry{ambiguous: true})
			continue
		}
		put(key, evalPyHandlerEntry{fn: fn})
	}
	return out, true
}

// --- Router Observation During Parse ---

func (f *sourceFile) routerParamPos(n *sitter.Node, env *scope, owner *facts.FunctionSummary) int {
	if n == nil || owner == nil {
		return 0
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n != nil && n.Kind() == "call" && f.text(n.ChildByFieldName("function")) == "str" && !env.hasName("str") {
		if arg := onlyChild(n.ChildByFieldName("arguments")); arg != nil {
			n = arg
		}
	}
	if n == nil || n.Kind() != "identifier" {
		return 0
	}
	b := env.lookup(f.text(n))
	if b.owner == owner && b.slot.Position >= 1 && b.slot.Field == "" {
		return b.slot.Position
	}
	return 0
}

func (f *sourceFile) matchPyTableLookup(n *sitter.Node, env *scope, owner *facts.FunctionSummary) (*handlerMapExpr, int) {
	if n == nil || owner == nil {
		return nil, 0
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil, 0
	}
	switch n.Kind() {
	case "subscript":
		kPos := f.routerParamPos(n.ChildByFieldName("subscript"), env, owner)
		if kPos == 0 {
			return nil, 0
		}
		tbl := f.buildHandlerMapExpr(n.ChildByFieldName("value"), env, 0)
		if tbl == nil {
			return nil, 0
		}
		return tbl, kPos
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.Kind() != "attribute" || f.text(fn.ChildByFieldName("attribute")) != "get" {
			return nil, 0
		}
		var posArgs []*sitter.Node
		for arg := range children(n.ChildByFieldName("arguments")) {
			if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
				return nil, 0
			}
			posArgs = append(posArgs, arg)
		}
		if len(posArgs) < 1 || len(posArgs) > 2 {
			return nil, 0
		}
		kPos := f.routerParamPos(posArgs[0], env, owner)
		if kPos == 0 {
			return nil, 0
		}
		tbl := f.buildHandlerMapExpr(fn.ChildByFieldName("object"), env, 0)
		if tbl == nil {
			return nil, 0
		}
		return tbl, kPos
	}
	return nil, 0
}

func (f *sourceFile) observePyLookupBinding(right *sitter.Node, env *scope, state walkState) *pyDispatchLookup {
	if state.body == 0 || right == nil {
		return nil
	}
	owner := f.graphs[state.body]
	if state.low.body != 0 {
		owner = f.graphs[state.low.body]
	}
	if owner == nil {
		return nil
	}
	tbl, kPos := f.matchPyTableLookup(right, env, owner)
	if tbl == nil {
		return nil
	}
	bodyID := state.body
	if state.low.body != 0 {
		bodyID = state.low.body
	}
	return &pyDispatchLookup{bodyID: bodyID, keyParamPos: kPos, tableExpr: tbl}
}

func (f *sourceFile) routerForBody(bodyID uintptr) *routerSummary {
	if f.bodyRouters == nil {
		f.bodyRouters = make(map[uintptr]*routerSummary)
	}
	r := f.bodyRouters[bodyID]
	if r == nil {
		r = &routerSummary{}
		f.bodyRouters[bodyID] = r
	}
	return r
}

func isRejectStatementBlock(body *sitter.Node) bool {
	if body == nil {
		return false
	}
	var last *sitter.Node
	for stmt := range children(body) {
		last = stmt
	}
	return last != nil && (last.Kind() == "raise_statement" || last.Kind() == "return_statement")
}

func (f *sourceFile) observePyRouterBranch(clause, body *sitter.Node, env *scope, state walkState) {
	if state.body == 0 || state.low.server != nil {
		return
	}
	owner := f.graphs[state.body]
	if owner == nil {
		return
	}
	var arg, value *sitter.Node
	var isMatchCase bool
	prefix := false
	negativeGuard := false
	var branchContainer *sitter.Node
	switch clause.Kind() {
	case "if_statement", "elif_clause":
		parent := clause.Parent()
		if clause.Kind() == "elif_clause" {
			parent = parent.Parent()
		}
		if !isDispatchContainer(parent, state.body) {
			return
		}
		cond := clause.ChildByFieldName("condition")
		if cond == nil {
			return
		}
		if cond.Kind() == "call" {
			attr := cond.ChildByFieldName("function")
			if attr == nil || attr.Kind() != "attribute" || f.text(attr.ChildByFieldName("attribute")) != "startswith" {
				return
			}
			arg = attr.ChildByFieldName("object")
			value = firstChild(cond.ChildByFieldName("arguments"))
			prefix = true
		} else {
			if cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 {
				return
			}
			op := cond.Child(1).Kind()
			if op == "!=" {
				if clause.Kind() != "if_statement" || parent == nil || parent.Kind() != "block" ||
					clause.ChildByFieldName("alternative") != nil || !isRejectStatementBlock(body) {
					return
				}
				negativeGuard = true
				branchContainer = parent
			} else if op != "==" {
				return
			}
			arg, value = cond.Child(0), cond.Child(2)
			if f.routerParamPos(value, env, owner) != 0 && f.routerParamPos(arg, env, owner) == 0 {
				arg, value = value, arg
			}
		}
	case "case_clause":
		parent := clause.Parent()
		if parent == nil {
			return
		}
		match := parent.Parent()
		if match == nil || match.Kind() != "match_statement" || match.ChildCount() != 4 || clause.ChildCount() != 4 {
			return
		}
		if !isDispatchContainer(match.Parent(), state.body) {
			return
		}
		arg = match.ChildByFieldName("subject")
		value = firstChild(firstChild(clause))
		isMatchCase = true
	default:
		return
	}
	paramPos := f.routerParamPos(arg, env, owner)
	if paramPos == 0 || value == nil {
		return
	}
	var name *string
	var expr *constExpr
	if isMatchCase && value.Kind() == "dotted_name" {
		ce := f.dottedConstExpr(value, env)
		if ce == nil {
			return
		}
		if !exprHasImport(ce) {
			if s := evalLocalConstString(ce, &f.remaining, 0); s != nil {
				name = s
			}
		}
		if name == nil {
			expr = ce
		}
	} else {
		if s := f.metadataLiteral(value, env); s != nil {
			name = s
		} else {
			expr = f.buildConstExpr(value, env)
		}
	}
	if name == nil && expr == nil {
		return
	}
	if !f.allowExpansion(64) {
		return
	}
	loc := f.location(body)
	if negativeGuard {
		if branchContainer == nil {
			return
		}
		loc = f.location(branchContainer)
	}
	r := f.routerForBody(state.body)
	r.branches = append(r.branches, paramBranchEntry{
		paramPos: paramPos,
		name:     name,
		expr:     expr,
		prefix:   prefix,
		location: loc,
	})
	if loc != nil {
		f.locations[*loc] = owner
	}
}

func (f *sourceFile) observePyRouterCall(call *sitter.Node, env *scope, state walkState) {
	bodyID := state.body
	if state.low.body != 0 {
		bodyID = state.low.body
	}
	if bodyID == 0 || (state.low.server != nil && (state.low.list || state.low.resource)) {
		return
	}
	isTop := f.isTopLevelRouterStmt(call, bodyID, false)
	isGuard := isTop || f.isTopLevelRouterStmt(call, bodyID, true)
	if !isGuard {
		return
	}
	owner := f.graphs[bodyID]
	if owner == nil {
		return
	}
	fnNode := call.ChildByFieldName("function")
	args := call.ChildByFieldName("arguments")
	if fnNode == nil || args == nil {
		return
	}

	// 1. Static handler lookup table call: HANDLERS[name](arguments), handler(arguments),
	// or polymorphic method dispatch: tool = TOOLS[name]; tool.execute(arguments).
	var tbl *handlerMapExpr
	var kPos int
	method := ""
	if fnNode.Kind() == "attribute" {
		attr := f.text(fnNode.ChildByFieldName("attribute"))
		if attr == "execute" || attr == "run" || attr == "call" {
			obj := fnNode.ChildByFieldName("object")
			if sub, key := f.matchPyTableLookup(obj, env, owner); sub != nil {
				tbl, kPos, method = sub, key, attr
			} else if obj != nil && obj.Kind() == "identifier" {
				if b := env.lookup(f.text(obj)); b.dispatchLookup != nil && b.dispatchLookup.bodyID == bodyID {
					tbl, kPos, method = b.dispatchLookup.tableExpr, b.dispatchLookup.keyParamPos, attr
				}
			}
		}
	}
	if tbl == nil {
		tbl, kPos = f.matchPyTableLookup(fnNode, env, owner)
		if tbl == nil && fnNode.Kind() == "identifier" {
			if b := env.lookup(f.text(fnNode)); b.dispatchLookup != nil && b.dispatchLookup.bodyID == bodyID {
				tbl = b.dispatchLookup.tableExpr
				kPos = b.dispatchLookup.keyParamPos
			}
		}
	}
	if tbl != nil {
		td := pyTableDispatch{
			keyParamPos: kPos,
			tableExpr:   tbl,
			method:      method,
		}
		pos := 0
		for arg := range children(args) {
			switch arg.Kind() {
			case "dictionary_splat":
				inner := firstChild(arg)
				if ap := f.routerParamPos(inner, env, owner); ap != 0 && ap != kPos {
					td.argsParamPos = ap
					td.isKwargsUnpack = true
					td.targetArgPos = 0
				}
			case "list_splat":
				return
			case "keyword_argument":
				if ap := f.routerParamPos(arg.ChildByFieldName("value"), env, owner); ap != 0 && ap != kPos {
					td.argsParamPos = ap
					// Keyword arg forwarding to unknown param name falls back unless single positional.
				}
			default:
				pos++
				if ap := f.routerParamPos(arg, env, owner); ap != 0 && ap != kPos {
					td.argsParamPos = ap
					td.targetArgPos = pos
				}
			}
		}
		if !f.allowExpansion(48) {
			return
		}
		r := f.routerForBody(bodyID)
		r.tableDispatches = append(r.tableDispatches, td)
		return
	}

	if !isTop {
		return
	}

	// 2. Delegated router call: dispatch_tool(name, arguments).
	fnID, imp, ok := f.resolveHandlerRef(fnNode, env)
	if !ok {
		return
	}
	var fwds []pyParamForward
	pos := 0
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat", "dictionary_splat":
			return
		case "keyword_argument":
			kw := f.text(arg.ChildByFieldName("name"))
			if fp := f.routerParamPos(arg.ChildByFieldName("value"), env, owner); fp != 0 {
				fwds = append(fwds, pyParamForward{fromPos: fp, toKw: kw})
			}
		default:
			pos++
			if fp := f.routerParamPos(arg, env, owner); fp != 0 {
				fwds = append(fwds, pyParamForward{fromPos: fp, toPos: pos})
			}
		}
	}
	if len(fwds) == 0 {
		return
	}
	if !f.allowExpansion(48 + len(fwds)*16) {
		return
	}
	r := f.routerForBody(bodyID)
	r.delegates = append(r.delegates, pyRouterDelegate{
		localFnID: fnID,
		imported:  imp,
		forwards:  fwds,
	})
}

// --- Finalizing Local Function Summaries & Router Links ---

func (f *sourceFile) buildLocalFunctionSummary(def *functionDef) *functionSummary {
	if def == nil {
		return nil
	}
	if f.fnSummaries == nil {
		f.fnSummaries = make(map[uint64]*functionSummary)
	}
	if existing := f.fnSummaries[def.id]; existing != nil {
		return existing
	}
	name := f.text(def.node.ChildByFieldName("name"))
	expr := docstring(def.node)
	doc := f.literal(expr)
	bodyID := def.node.ChildByFieldName("body").Id()
	fn := &functionSummary{
		id:               def.id,
		name:             name,
		location:         f.location(def.node),
		params:           def.params,
		doc:              doc,
		docResolved:      expr == nil || doc != nil,
		body:             f.bodySummary(bodyID),
		router:           f.bodyRouters[bodyID],
		listings:         slices.Clone(def.listings),
		resourceListings: slices.Clone(def.resourceListings),
	}
	if fn.router != nil {
		fn.router.paramNames = f.fnParamNames[def.id]
	}
	fn.metadataBytes = len(name) + len(f.path)
	if doc != nil {
		fn.metadataBytes += len(*doc)
	}
	for _, p := range fn.params {
		fn.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			fn.metadataBytes += len(*p.Description)
		}
	}
	f.fnSummaries[def.id] = fn
	return fn
}

func (f *sourceFile) bindRouterLocalFns() {
	bindMap := func(m *handlerMapExpr) {
		var walk func(*handlerMapExpr, int)
		walk = func(cur *handlerMapExpr, depth int) {
			if cur == nil || depth > maxConstDepth+2 || cur.isImport {
				return
			}
			for i := range cur.entries {
				e := &cur.entries[i]
				if e.spread != nil {
					walk(e.spread, depth+1)
				}
				if e.localFnID != 0 && e.localFn == nil {
					if def := f.fnDefsByID[e.localFnID]; def != nil {
						e.localFn = f.buildLocalFunctionSummary(def)
					}
				}
			}
		}
		walk(m, 0)
	}
	bindColl := func(c *loopCollectionExpr) {
		var walk func(*loopCollectionExpr, int)
		walk = func(cur *loopCollectionExpr, depth int) {
			if cur == nil || depth > maxConstDepth+2 {
				return
			}
			for i := range cur.elements {
				el := &cur.elements[i]
				if el.expr != nil {
					walk(el.expr, depth+1)
				}
				if el.item != nil && el.item.localFnID != 0 && el.item.localFn == nil {
					if def := f.fnDefsByID[el.item.localFnID]; def != nil {
						el.item.localFn = f.buildLocalFunctionSummary(def)
					}
				}
			}
			walk(cur.left, depth+1)
			walk(cur.right, depth+1)
		}
		walk(c, 0)
	}
	for _, r := range f.bodyRouters {
		for i := range r.tableDispatches {
			bindMap(r.tableDispatches[i].tableExpr)
		}
		for i := range r.delegates {
			d := &r.delegates[i]
			if d.localFnID != 0 && d.localFn == nil {
				if def := f.fnDefsByID[d.localFnID]; def != nil {
					d.localFn = f.buildLocalFunctionSummary(def)
				}
			}
		}
	}
	for _, hm := range f.allHandlerMaps {
		bindMap(hm)
	}
	for _, lc := range f.allLoopColls {
		bindColl(lc)
	}
	for i := range f.pendingLoops {
		bindMap(f.pendingLoops[i].mapExpr)
		bindColl(f.pendingLoops[i].collExpr)
	}
	for i := range f.deferredLoops {
		bindMap(f.deferredLoops[i].loop.mapExpr)
		bindColl(f.deferredLoops[i].loop.collExpr)
	}
}

// --- Link-Time Dispatch Router Resolution ---

type resolvedPyDispatch struct {
	location       *model.Location
	body           bodySummary
	branch         *model.Location
	dispatchArgPos int // 0 => kwargs/normal formal params; 1+ => positional dict arg
}

func (f *moduleSummary) resolveRouterDispatch(modules map[string]*moduleSummary, fn *functionSummary, toolName string, namePos, argsPos, depth int, seen []*functionSummary) (resolvedPyDispatch, bool) {
	if !f.allowExpansion(16) || fn == nil || fn.router == nil || depth > maxRouterDepth || slices.Contains(seen, fn) {
		return resolvedPyDispatch{}, false
	}
	seen = append(seen, fn)
	r := fn.router

	var found *resolvedPyDispatch
	ambig := false
	record := func(cand resolvedPyDispatch) {
		if ambig {
			return
		}
		if found != nil {
			if found.location != nil && cand.location != nil && *found.location == *cand.location && found.dispatchArgPos == cand.dispatchArgPos {
				return
			}
			ambig = true
			return
		}
		c := cand
		found = &c
	}

	// 1. Direct if/elif/match branches on namePos.
	matchedBranchCount := 0
	var matchedBranch *model.Location
	for _, br := range r.branches {
		if br.paramPos != namePos || br.prefix {
			continue
		}
		var bName string
		switch {
		case br.name != nil:
			bName = *br.name
		case br.expr != nil:
			s := f.evalConstString(modules, br.expr)
			if s == nil {
				continue
			}
			bName = *s
		default:
			continue
		}
		if bName == toolName {
			matchedBranchCount++
			matchedBranch = br.location
		}
	}
	if matchedBranchCount > 1 {
		ambig = true
	} else if matchedBranchCount == 1 && matchedBranch != nil {
		record(resolvedPyDispatch{
			location:       matchedBranch,
			body:           fn.body,
			branch:         matchedBranch,
			dispatchArgPos: argsPos,
		})
	}

	// 2. Static handler lookup tables.
	for _, td := range r.tableDispatches {
		if f.remaining < 0 {
			return resolvedPyDispatch{}, false
		}
		if td.keyParamPos != namePos {
			continue
		}
		hmap, ok := f.evalHandlerMap(modules, td.tableExpr, nil, 0)
		if !ok {
			continue
		}
		entry, exists := hmap[toolName]
		if !exists {
			continue
		}
		if entry.ambiguous {
			ambig = true
			continue
		}
		argPos := 0
		if !td.isKwargsUnpack {
			switch {
			case td.argsParamPos == argsPos && td.targetArgPos > 0:
				argPos = td.targetArgPos
			case td.targetArgPos > 0:
				argPos = td.targetArgPos
			default:
				argPos = 1
			}
		}
		if td.method != "" {
			if entry.class == nil {
				ambig = true
				continue
			}
			method := resolveClassMethodSummary(modules, classRef{local: entry.class}, td.method, false, 0, nil)
			if method == nil || method.location == nil {
				ambig = true
				continue
			}
			record(resolvedPyDispatch{
				location:       method.location,
				body:           method.body,
				branch:         nil,
				dispatchArgPos: argPos,
			})
			continue
		}
		if entry.class != nil || entry.fn == nil {
			ambig = true
			continue
		}
		record(resolvedPyDispatch{
			location:       entry.fn.location,
			body:           entry.fn.body,
			branch:         nil,
			dispatchArgPos: argPos,
		})
	}

	// 3. Delegated router functions (depth <= 4).
	if depth < maxRouterDepth {
		for _, del := range r.delegates {
			if f.remaining < 0 {
				return resolvedPyDispatch{}, false
			}
			callee := del.localFn
			if callee == nil && del.imported.file != "" {
				callee = resolveHandler(modules, del.imported)
			}
			if callee == nil || callee.router == nil {
				continue
			}
			resolveToPos := func(pf pyParamForward) int {
				if pf.toPos > 0 {
					return pf.toPos
				}
				for i, pn := range callee.router.paramNames {
					if pn == pf.toKw {
						return i + 1
					}
				}
				return 0
			}
			var nextNamePos, nextArgsPos int
			for _, pf := range del.forwards {
				to := resolveToPos(pf)
				if to == 0 {
					continue
				}
				if pf.fromPos == namePos && nextNamePos == 0 {
					nextNamePos = to
				}
				if argsPos > 0 && pf.fromPos == argsPos && nextArgsPos == 0 {
					nextArgsPos = to
				}
			}
			if nextNamePos == 0 {
				continue
			}
			if res, ok := f.resolveRouterDispatch(modules, callee, toolName, nextNamePos, nextArgsPos, depth+1, seen); ok {
				record(res)
			}
		}
	}

	if ambig || found == nil {
		return resolvedPyDispatch{}, false
	}
	return *found, true
}

func (f *moduleSummary) bindDispatch(modules map[string]*moduleSummary, ds *dispatchSummary, t *registration, gaps *[]model.UnresolvedRegistration) {
	recordGap := func() {
		loc := t.gapLocation()
		if t.proxyGap && t.gapSite != nil {
			loc = t.gapSite
		}
		if loc == nil {
			return
		}
		if t.manifest || t.proxyGap {
			key := model.UnresolvedRegistration{Path: loc.Path, Line: loc.StartLine, Reason: "unresolved_dispatch"}
			if f.manifestGapKeys == nil {
				f.manifestGapKeys = make(map[model.UnresolvedRegistration]bool)
			}
			if f.manifestGapKeys[key] {
				return
			}
			f.manifestGapKeys[key] = true
		}
		listingGap(gaps, loc, "unresolved_dispatch")
	}
	setDispatchLocation := func(loc *model.Location) {
		if t.manifest {
			t.SourceLocation = loc
		} else {
			t.DeclarationLocation, t.SourceLocation = t.SourceLocation, loc
		}
	}
	if ds == nil || ds.dispatchers != 1 {
		recordGap()
		return
	}
	if branch, ok := ds.branches[t.Name]; ok && branch.location != nil {
		setDispatchLocation(branch.location)
		t.dispatch, t.dispatchArgPos, t.body = true, 2, branch.body
		return
	}
	router := ds.callRouter
	if router == nil && (ds.callRef.file != "" || ds.callRef.name != "") {
		router = resolveHandler(modules, ds.callRef)
	}
	if router != nil {
		if res, ok := f.resolveRouterDispatch(modules, router, t.Name, 1, 2, 0, nil); ok {
			setDispatchLocation(res.location)
			t.dispatch = res.dispatchArgPos > 0
			t.dispatchArgPos = res.dispatchArgPos
			t.branch = res.branch
			t.body = res.body
			return
		}
	}
	recordGap()
}

// --- Python Bounded Static-Array Loop Unrolling ---

func (f *sourceFile) readAnnotationNode(tool *registration, annotation *sitter.Node, env *scope) (hints model.Annotations, annotationTitleOpaque bool) {
	if annotation == nil || annotation.Kind() == "none" {
		return hints, false
	}
	values := [...]**bool{&hints.ReadOnlyHint, &hints.DestructiveHint, &hints.OpenWorldHint}
	var nested *sitter.Node
	if annotation.Kind() == "call" {
		class := env.resolve(f.text(annotation.ChildByFieldName("function")))
		if isToolAnnotationsClass(class) {
			nested = annotation.ChildByFieldName("arguments")
		}
	}
	hasSplat := keywordSplat(nested) != nil
	var dictFields map[string]*sitter.Node
	dictComplete := true
	if annotation.Kind() == "dictionary" {
		dictFields, dictComplete = f.literalKeys(annotation)
	}
	switch {
	case hasSplat || (nested == nil && annotation.Kind() != "dictionary"):
		annotationTitleOpaque = true
	case dictFields != nil && dictFields["title"] != nil && dictFields["title"].Kind() != "none":
		var ok bool
		hints.Title, ok = f.description(tool, "annotation:title", dictFields["title"], env)
		annotationTitleOpaque = !ok
	case !dictComplete:
		annotationTitleOpaque = true
	case nested != nil:
		if title := f.keyword(nested, "title"); title != nil && title.Kind() != "none" {
			var ok bool
			hints.Title, ok = f.description(tool, "annotation:title", title, env)
			annotationTitleOpaque = !ok
		}
	}
	opaque := hasSplat || (nested == nil && annotation.Kind() != "dictionary") || !dictComplete
	for i, key := range hintKeys {
		snake := hintSnakeKeys[i]
		var value *sitter.Node
		if nested != nil {
			value = keywordHint(nested, f, key, snake)
		} else if dictFields != nil {
			value = dictFields[key]
			if value == nil {
				value = dictFields[snake]
			}
		}
		if !opaque {
			if value == nil || value.Kind() == "none" {
				continue
			}
			switch value.Kind() {
			case "true", "false":
				b := value.Kind() == "true"
				*values[i] = &b
				continue
			}
		}
		tool.gaps = append(tool.gaps, "annotation:"+key)
	}
	return hints, annotationTitleOpaque
}

func (f *sourceFile) buildLoopSpecItem(n *sitter.Node, env *scope) *loopSpecItem {
	if n == nil || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	item := &loopSpecItem{}
	fillField := func(key string, val *sitter.Node) {
		switch key {
		case "name":
			if s := f.metadataLiteral(val, env); s != nil {
				item.name = s
				item.metadataBytes += len(*s)
			} else if ce := f.buildConstExpr(val, env); ce != nil {
				item.nameExpr = ce
			}
		case "fn", "func", "handler", "callback", "execute":
			if fnID, imp, ok := f.resolveHandlerRef(val, env); ok {
				item.localFnID = fnID
				item.imported = imp
				item.hasHandler = true
			}
		case "description":
			if val.Kind() == "none" {
				return
			}
			item.descPresent = true
			if s := f.metadataLiteral(val, env); s != nil {
				item.desc = s
				item.metadataBytes += len(*s)
			} else if ce := f.buildConstExpr(val, env); ce != nil {
				item.descExpr = ce
			} else {
				item.descUnresolved = true
			}
		case "title":
			if val.Kind() == "none" {
				return
			}
			if s := f.metadataLiteral(val, env); s != nil {
				item.title = s
				item.metadataBytes += len(*s)
			} else if ce := f.buildConstExpr(val, env); ce != nil {
				item.titleExpr = ce
			} else {
				item.titleOpaque = true
			}
		case "annotations":
			if val.Kind() == "none" {
				return
			}
			item.hasAnnotations = true
			var tmp registration
			item.annotations, item.annTitleOpaque = f.readAnnotationNode(&tmp, val, env)
			item.annTitleExpr = tmp.pendingAnnTitle
			item.gaps = append(item.gaps, tmp.gaps...)
		}
	}

	switch n.Kind() {
	case "identifier":
		if fnID, imp, ok := f.resolveHandlerRef(n, env); ok {
			item.localFnID = fnID
			item.imported = imp
			item.hasHandler = true
			item.metadataBytes += 64 + len(f.text(n))
		} else {
			return nil
		}
	case "attribute":
		if fnID, imp, ok := f.resolveHandlerRef(n, env); ok {
			item.localFnID = fnID
			item.imported = imp
			item.hasHandler = true
			item.metadataBytes += 64 + len(f.text(n))
		} else {
			return nil
		}
	case "dictionary":
		keys, complete := f.literalKeys(n)
		if !complete || len(keys) == 0 {
			return nil
		}
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			fillField(k, keys[k])
		}
	case "call":
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return nil
		}
		hasKw := false
		for arg := range children(args) {
			if arg.Kind() != "keyword_argument" {
				return nil
			}
			hasKw = true
			fillField(f.text(arg.ChildByFieldName("name")), arg.ChildByFieldName("value"))
		}
		if !hasKw {
			return nil
		}
	case "tuple", "list":
		// Support 2-tuple (name, fn)
		a0 := nthChild(n, 0)
		a1 := nthChild(n, 1)
		if a0 == nil || a1 == nil || nthChild(n, 2) != nil {
			return nil
		}
		fillField("name", a0)
		fillField("fn", a1)
	default:
		return nil
	}
	if !item.hasHandler && item.name == nil && item.nameExpr == nil {
		return nil
	}
	item.metadataBytes += 128
	if !f.allowExpansion(item.metadataBytes) {
		return nil
	}
	return item
}

func (f *sourceFile) buildLoopCollectionExpr(n *sitter.Node, env *scope, depth int) *loopCollectionExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "identifier":
		b := f.lookupListing(env, f.text(n))
		if b.loopColl != nil {
			return b.loopColl
		}
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &loopCollectionExpr{kind: loopCollImport, ref: b.imported}
		}
		return nil
	case "attribute":
		b := f.listedBinding(n, env)
		if b.imported.file != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &loopCollectionExpr{kind: loopCollImport, ref: b.imported}
		}
		return nil
	case "list", "tuple":
		var elems []loopCollElem
		for child := range children(n) {
			if f.remaining < 0 {
				return nil
			}
			if len(elems) >= maxStaticListItems {
				return &loopCollectionExpr{kind: loopCollSeq, opaque: true}
			}
			if child.Kind() == "list_splat" {
				sub := f.buildLoopCollectionExpr(firstChild(child), env, depth+1)
				if sub == nil {
					return nil
				}
				elems = append(elems, loopCollElem{spread: true, expr: sub})
				continue
			}
			item := f.buildLoopSpecItem(child, env)
			if item == nil {
				return nil
			}
			elems = append(elems, loopCollElem{item: item})
		}
		if !f.allowExpansion(32 + len(elems)*16) {
			return nil
		}
		return &loopCollectionExpr{kind: loopCollSeq, elements: elems}
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || f.text(op) != "+" {
			return nil
		}
		left := f.buildLoopCollectionExpr(n.ChildByFieldName("left"), env, depth+1)
		right := f.buildLoopCollectionExpr(n.ChildByFieldName("right"), env, depth+1)
		if left == nil || right == nil {
			return nil
		}
		if !f.allowExpansion(32) {
			return nil
		}
		return &loopCollectionExpr{kind: loopCollConcat, left: left, right: right}
	}
	return nil
}

func (f *sourceFile) lookupModuleBinding(env *scope, name string) binding {
	for s := env; s != nil; s = s.parent {
		if s.writes != nil {
			if reassigned, ok := s.writes[name]; ok && reassigned {
				return binding{}
			}
		}
		if b, ok := s.names[name]; ok {
			if s.parent == nil && f.unstable[name] {
				return binding{}
			}
			return b
		}
	}
	return binding{}
}

func (f *sourceFile) buildModuleListExpr(n *sitter.Node, env *scope, depth int) *moduleListExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "identifier":
		b := f.lookupModuleBinding(env, f.text(n))
		if b.moduleList != nil {
			return b.moduleList
		}
		if b.imported.file != "" && b.imported.name != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &moduleListExpr{importRef: b.imported, imported: true}
		}
		return nil
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" {
			if !f.allowExpansion(32 + len(sym.name)) {
				return nil
			}
			return &moduleListExpr{importRef: sym, imported: true}
		}
		return nil
	case "list", "tuple":
		var refs []string
		for child := range children(n) {
			if f.remaining < 0 {
				return nil
			}
			if len(refs) >= maxStaticListItems {
				return nil
			}
			item := child
			for d := 0; item != nil && item.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
				item = firstChild(item)
			}
			if item == nil || item.Kind() != "identifier" {
				return nil
			}
			b := f.lookupModuleBinding(env, f.text(item))
			if b.moduleRef == "" {
				return nil
			}
			refs = append(refs, b.moduleRef)
		}
		if len(refs) == 0 || !f.allowExpansion(32+len(refs)*16) {
			return nil
		}
		return &moduleListExpr{refs: refs}
	}
	return nil
}

func (f *sourceFile) matchModuleForLoop(forNode *sitter.Node, env *scope) *moduleLoopCtx {
	if forNode == nil || forNode.Kind() != "for_statement" {
		return nil
	}
	left := forNode.ChildByFieldName("left")
	right := forNode.ChildByFieldName("right")
	if left == nil || right == nil || left.Kind() != "identifier" {
		return nil
	}
	list := f.buildModuleListExpr(right, env, 0)
	if list == nil {
		return nil
	}
	return &moduleLoopCtx{varName: f.text(left), list: list}
}

func (f *sourceFile) buildStaticKeyDictExpr(n *sitter.Node, env *scope, depth int) *staticKeyDictExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "identifier":
		b := f.lookupModuleBinding(env, f.text(n))
		if b.staticKeys != nil {
			return b.staticKeys
		}
		if b.imported.file != "" && b.imported.name != "" {
			if !f.allowExpansion(32 + len(b.imported.name)) {
				return nil
			}
			return &staticKeyDictExpr{imported: true, ref: b.imported}
		}
		return nil
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" {
			if !f.allowExpansion(32 + len(sym.name)) {
				return nil
			}
			return &staticKeyDictExpr{imported: true, ref: sym}
		}
		return nil
	case "dictionary":
		var keys []string
		seen := make(map[string]bool)
		for item := range children(n) {
			if f.remaining < 0 {
				return nil
			}
			if item.Kind() != "pair" {
				return &staticKeyDictExpr{invalid: true}
			}
			key := f.literal(item.ChildByFieldName("key"))
			if key == nil {
				return &staticKeyDictExpr{invalid: true}
			}
			if seen[*key] {
				continue
			}
			if len(keys) >= maxStaticListItems {
				return &staticKeyDictExpr{overCap: true}
			}
			seen[*key] = true
			keys = append(keys, *key)
		}
		if !f.allowExpansion(32 + len(keys)*16) {
			return nil
		}
		return &staticKeyDictExpr{keys: keys}
	}
	return nil
}

func (f *sourceFile) matchKeyDictForLoop(forNode *sitter.Node, env *scope) *keyDictLoopCtx {
	if forNode == nil || forNode.Kind() != "for_statement" {
		return nil
	}
	left := forNode.ChildByFieldName("left")
	right := forNode.ChildByFieldName("right")
	if left == nil || right == nil || left.Kind() != "identifier" {
		return nil
	}
	return &keyDictLoopCtx{varName: f.text(left), keys: f.buildStaticKeyDictExpr(right, env, 0)}
}

func resolveStaticKeyDict(modules map[string]*moduleSummary, mod *moduleSummary, expr *staticKeyDictExpr, seen []symbol, depth int, budget *int) ([]string, bool) {
	if expr == nil || depth > maxPropDepth || budget == nil || *budget < 0 {
		return nil, false
	}
	if !expr.imported {
		if expr.invalid || expr.overCap || expr.unstable || len(expr.keys) > maxStaticListItems {
			return nil, false
		}
		return slices.Clone(expr.keys), true
	}
	*budget -= 16
	if *budget < 0 {
		return nil, false
	}
	ref := expr.ref
	if ref.file == "" || ref.name == "" || slices.Contains(seen, ref) {
		return nil, false
	}
	seen = append(seen, ref)
	target := modules[ref.file]
	if target == nil || !target.allowExpansion(16) {
		return nil, false
	}
	e, ok := target.exports[ref.name]
	if !ok || e.unstable {
		return nil, false
	}
	if e.ref.file != "" {
		return resolveStaticKeyDict(modules, mod, &staticKeyDictExpr{imported: true, ref: e.ref}, seen, depth+1, budget)
	}
	if e.staticKeys != nil {
		return resolveStaticKeyDict(modules, target, e.staticKeys, seen, depth+1, budget)
	}
	return nil, false
}

func (f *sourceFile) parseDictKeyFieldSpec(val *sitter.Node, env *scope, shadowed map[string]bool) kwargsFieldSpec {
	if val == nil {
		return kwargsFieldSpec{}
	}
	if val.Kind() == "none" {
		return kwargsFieldSpec{present: true, none: true}
	}
	spec := kwargsFieldSpec{present: true}
	if ce := f.kwargsConstExpr(val, env, shadowed); ce != nil {
		spec.expr = ce
	} else {
		spec.dynamic = true
	}
	return spec
}

func (f *sourceFile) parseDictKeyHandlerTemplate(n *sitter.Node, nameParam string, params map[string]bool, locals map[string]bool, env *scope, depth int) *dictKeyHandlerTemplate {
	if n == nil || depth > maxDepth {
		return nil
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	if n.Kind() == "conditional_expression" {
		cond := nthChild(n, 1)
		if cond == nil || cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 || cond.Child(1).Kind() != "==" {
			return nil
		}
		lhs, rhs := cond.Child(0), cond.Child(2)
		var key *string
		switch {
		case lhs.Kind() == "identifier" && f.text(lhs) == nameParam:
			key = f.literal(rhs)
		case rhs.Kind() == "identifier" && f.text(rhs) == nameParam:
			key = f.literal(lhs)
		}
		if key == nil {
			return nil
		}
		whenTrue := f.parseDictKeyHandlerTemplate(nthChild(n, 0), nameParam, params, locals, env, depth+1)
		whenFalse := f.parseDictKeyHandlerTemplate(nthChild(n, 2), nameParam, params, locals, env, depth+1)
		if whenTrue == nil || whenFalse == nil {
			return nil
		}
		return &dictKeyHandlerTemplate{condKey: *key, whenTrue: whenTrue, whenFalse: whenFalse}
	}
	leaf := func(ref symbol) *dictKeyHandlerTemplate {
		if ref.file == "" || ref.name == "" {
			return nil
		}
		return &dictKeyHandlerTemplate{leaf: &dictKeyHandlerLeaf{ref: ref}}
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if params[name] || locals[name] || f.unstable[name] {
			return nil
		}
		b := env.lookup(name)
		if b.fn != nil {
			if b.fn.node == nil {
				return nil
			}
			parent := b.fn.node.Parent()
			if parent != nil && parent.Kind() == "decorated_definition" {
				parent = parent.Parent()
			}
			if parent == nil || parent.Kind() != "module" {
				return nil
			}
			return leaf(symbol{file: f.path, name: name})
		}
		if b.imported.file != "" && b.imported.name != "" {
			return leaf(b.imported)
		}
		if b.constant != nil || b.constVal != nil || b.class != nil || b.classID != 0 || b.subclass != unknownServer ||
			b.instanceClass.local != nil || b.instanceClass.imported.file != "" || b.qualified != "" || b.fn != nil {
			return nil
		}
		// A forward reference to a module-level function defined later.
		return leaf(symbol{file: f.path, name: name})
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" && sym.name != "" {
			return leaf(sym)
		}
	}
	return nil
}

// summarizeDictKeyLoopHelper recognizes a one-hop helper whose body calls
// <server>.add_tool(handlerExpr, name=<param>, ...). The handler expression may
// be a direct function or a conditional chain comparing the name parameter to
// literal string keys.
func (f *sourceFile) summarizeDictKeyLoopHelper(fn *sitter.Node, outer *scope) *dictKeyLoopSummary {
	if fn == nil || fn.Kind() != "function_definition" || outer == nil || f.remaining < 0 {
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	raw := f.rawFunctionParams(fn)
	params := make(map[string]bool, len(raw))
	paramPos := make(map[string]int, len(raw))
	pos := 0
	for _, p := range raw {
		params[p.name] = true
		if p.isArgs || p.isKwargs || p.kwOnly {
			continue
		}
		pos++
		paramPos[p.name] = pos
	}
	var addCalls []*sitter.Node
	steps := 0
	var walk func(n *sitter.Node, depth int)
	walk = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || steps > 20000 {
			return
		}
		steps++
		if n.Id() != body.Id() {
			switch n.Kind() {
			case "function_definition", "class_definition", "lambda":
				return
			}
		}
		if n.Kind() == "call" {
			callee := n.ChildByFieldName("function")
			if callee != nil && callee.Kind() == "attribute" && f.text(callee.ChildByFieldName("attribute")) == "add_tool" {
				addCalls = append(addCalls, n)
			}
		}
		for child := range children(n) {
			walk(child, depth+1)
		}
	}
	walk(body, 0)
	if len(addCalls) != 1 || f.remaining < 0 {
		return nil
	}
	locals, localsOK := f.collectLocalTargets(body)
	if !localsOK {
		return nil
	}
	shadowed := make(map[string]bool, len(params)+len(locals))
	for k := range params {
		shadowed[k] = true
	}
	for k := range locals {
		shadowed[k] = true
	}
	call := addCalls[0]
	callee := call.ChildByFieldName("function")
	serverNode := callee.ChildByFieldName("object")
	if serverNode == nil || serverNode.Kind() != "identifier" {
		return nil
	}
	serverParam := f.text(serverNode)
	if !params[serverParam] {
		return nil
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	var handlerArg *sitter.Node
	nameParam := ""
	descSpec, titleSpec := kwargsFieldSpec{}, kwargsFieldSpec{}
	var annSummary *kwargsAnnotationSummary
	annDynamic := false
	pos = 0
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat", "dictionary_splat":
			return nil
		case "keyword_argument":
			kw := f.text(arg.ChildByFieldName("name"))
			val := arg.ChildByFieldName("value")
			switch kw {
			case "name":
				if val == nil || val.Kind() != "identifier" || !params[f.text(val)] || nameParam != "" {
					return nil
				}
				nameParam = f.text(val)
			case "fn":
				if handlerArg != nil {
					return nil
				}
				handlerArg = val
			case "description":
				descSpec = f.parseDictKeyFieldSpec(val, outer, shadowed)
			case "title":
				titleSpec = f.parseDictKeyFieldSpec(val, outer, shadowed)
			case "annotations":
				if val != nil && val.Kind() == "none" {
					annSummary, annDynamic = nil, false
				} else if ann, ok := f.summarizeKwargsAnnotation(val, outer, shadowed); ok {
					annSummary, annDynamic = ann, false
				} else {
					annSummary, annDynamic = nil, true
				}
			}
		default:
			pos++
			switch pos {
			case 1:
				if handlerArg != nil {
					return nil
				}
				handlerArg = arg
			case 2:
				if nameParam != "" || arg.Kind() != "identifier" || !params[f.text(arg)] {
					return nil
				}
				nameParam = f.text(arg)
			default:
				return nil
			}
		}
	}
	if handlerArg == nil || nameParam == "" || nameParam == serverParam {
		return nil
	}
	handler := f.parseDictKeyHandlerTemplate(handlerArg, nameParam, params, locals, outer, 0)
	if handler == nil {
		return nil
	}
	return &dictKeyLoopSummary{
		serverParam:        serverParam,
		serverParamPos:     paramPos[serverParam],
		nameParam:          nameParam,
		nameParamPos:       paramPos[nameParam],
		handler:            handler,
		desc:               descSpec,
		title:              titleSpec,
		annotations:        annSummary,
		annotationsDynamic: annDynamic,
	}
}

func resolveDictKeyLoopTarget(modules map[string]*moduleSummary, ref summaryRef, budget *int) (summary *dictKeyLoopSummary, knownNonHelper bool) {
	if budget == nil {
		return nil, false
	}
	if ref.local {
		if *budget < 0 || ref.file == "" || ref.fnID == 0 {
			return nil, false
		}
		*budget -= 16
		m := modules[ref.file]
		if m == nil {
			return nil, false
		}
		return m.dictKeyHelpers[ref.fnID], false
	}
	cur := ref.sym
	seen := make(map[symbol]bool)
	for i := 0; i <= maxPropDepth; i++ {
		*budget -= 16
		if *budget < 0 || cur.file == "" || cur.name == "" || seen[cur] {
			return nil, false
		}
		seen[cur] = true
		m := modules[cur.file]
		if m == nil {
			return nil, false
		}
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			return nil, false
		}
		if e.ref.file != "" {
			cur = e.ref
			continue
		}
		if e.fn != nil && e.fn.id != 0 {
			s := m.dictKeyHelpers[e.fn.id]
			return s, s == nil
		}
		return nil, false
	}
	return nil, false
}

func resolveDictKeyHandler(tpl *dictKeyHandlerTemplate, key string, depth int) *dictKeyHandlerLeaf {
	if tpl == nil || depth > maxDepth {
		return nil
	}
	if tpl.leaf != nil {
		return tpl.leaf
	}
	if key == tpl.condKey {
		return resolveDictKeyHandler(tpl.whenTrue, key, depth+1)
	}
	return resolveDictKeyHandler(tpl.whenFalse, key, depth+1)
}

func (p *pendingDictKeyLoop) matchesSummary(summary *dictKeyLoopSummary) bool {
	if p == nil || summary == nil {
		return false
	}
	if p.keyArgKeyword != "" {
		if summary.nameParam != p.keyArgKeyword {
			return false
		}
	} else if p.keyArgPos == 0 || summary.nameParamPos != p.keyArgPos {
		return false
	}
	if p.serverArgKeyword != "" {
		if summary.serverParam != p.serverArgKeyword {
			return false
		}
	} else if p.serverArgPos == 0 || summary.serverParamPos != p.serverArgPos {
		return false
	}
	return true
}

func (f *sourceFile) matchStaticForLoop(forNode *sitter.Node, env *scope) *staticLoopCtx {
	if forNode == nil || forNode.Kind() != "for_statement" {
		return nil
	}
	left := forNode.ChildByFieldName("left")
	right := forNode.ChildByFieldName("right")
	if left == nil || right == nil {
		return nil
	}
	var itemVar, nameVar, fnVar string
	switch left.Kind() {
	case "identifier":
		itemVar = f.text(left)
	case "pattern_list", "tuple_pattern", "list_pattern":
		p0 := nthChild(left, 0)
		p1 := nthChild(left, 1)
		if p0 == nil || p1 == nil || nthChild(left, 2) != nil || p0.Kind() != "identifier" || p1.Kind() != "identifier" {
			return nil
		}
		nameVar = f.text(p0)
		fnVar = f.text(p1)
	default:
		return nil
	}
	// Check TOOL_MAP.items()
	if nameVar != "" && fnVar != "" && right.Kind() == "call" {
		fn := right.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "items" && firstChild(right.ChildByFieldName("arguments")) == nil {
			if hm := f.buildHandlerMapExpr(fn.ChildByFieldName("object"), env, 0); hm != nil {
				return &staticLoopCtx{isItems: true, mapExpr: hm, nameVar: nameVar, fnVar: fnVar}
			}
		}
	}
	if coll := f.buildLoopCollectionExpr(right, env, 0); coll != nil {
		return &staticLoopCtx{collExpr: coll, itemVar: itemVar, nameVar: nameVar, fnVar: fnVar}
	}
	return nil
}

func (f *sourceFile) classifyPyLoopExpr(n *sitter.Node, ctx *staticLoopCtx) pyLoopField {
	if n == nil || ctx == nil {
		return pyLoopFieldNone
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return pyLoopFieldNone
	}
	mapKey := func(k string) pyLoopField {
		switch k {
		case "name":
			return pyLoopFieldName
		case "fn", "func", "handler", "callback", "execute":
			return pyLoopFieldFn
		case "description":
			return pyLoopFieldDesc
		case "title":
			return pyLoopFieldTitle
		case "annotations":
			return pyLoopFieldAnnotations
		default:
			return pyLoopFieldNone
		}
	}
	switch n.Kind() {
	case "identifier":
		id := f.text(n)
		if ctx.nameVar != "" && id == ctx.nameVar {
			return pyLoopFieldName
		}
		if ctx.fnVar != "" && id == ctx.fnVar {
			return pyLoopFieldFn
		}
		if ctx.itemVar != "" && id == ctx.itemVar {
			return pyLoopFieldFn
		}
	case "attribute":
		obj := n.ChildByFieldName("object")
		if ctx.itemVar != "" && obj != nil && obj.Kind() == "identifier" && f.text(obj) == ctx.itemVar {
			return mapKey(f.text(n.ChildByFieldName("attribute")))
		}
	case "subscript":
		obj := n.ChildByFieldName("value")
		if ctx.itemVar != "" && obj != nil && obj.Kind() == "identifier" && f.text(obj) == ctx.itemVar {
			if k := f.literal(n.ChildByFieldName("subscript")); k != nil {
				return mapKey(*k)
			}
		}
	}
	return pyLoopFieldNone
}

func (f *sourceFile) matchStaticLoopAddTool(call, ref, args *sitter.Node, ctx *staticLoopCtx) *pendingLoopReg {
	if ctx == nil || ref == nil {
		return nil
	}
	if f.classifyPyLoopExpr(ref, ctx) != pyLoopFieldFn {
		return nil
	}
	if keywordSplat(args) != nil {
		return nil
	}
	for arg := range children(args) {
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			return nil
		}
	}
	reg := &pendingLoopReg{
		site:       *f.location(call),
		isItems:    ctx.isItems,
		mapExpr:    ctx.mapExpr,
		collExpr:   ctx.collExpr,
		inheritDoc: true,
	}
	if nameNode := f.registrationName(call, args); nameNode != nil && nameNode.Kind() != "none" {
		if f.classifyPyLoopExpr(nameNode, ctx) != pyLoopFieldName {
			return nil
		}
		reg.useName = true
	}
	if descNode := f.registrationDescription(call, args); descNode != nil && descNode.Kind() != "none" {
		if f.classifyPyLoopExpr(descNode, ctx) != pyLoopFieldDesc {
			return nil
		}
		reg.useDesc = true
		reg.inheritDoc = false
	}
	if titleNode := f.keyword(args, "title"); titleNode != nil && titleNode.Kind() != "none" {
		if f.classifyPyLoopExpr(titleNode, ctx) != pyLoopFieldTitle {
			return nil
		}
		reg.useTitle = true
	}
	if annNode := f.keyword(args, "annotations"); annNode != nil && annNode.Kind() != "none" {
		if f.classifyPyLoopExpr(annNode, ctx) != pyLoopFieldAnnotations {
			return nil
		}
		reg.useAnn = true
	}
	return reg
}

func (f *moduleSummary) evalLoopCollection(modules map[string]*moduleSummary, expr *loopCollectionExpr, stack []symbol, depth int, out *[]*loopSpecItem) (ok bool, overCap bool) {
	if !f.allowExpansion(16) || depth > 16 || expr == nil {
		return false, false
	}
	if expr.opaque {
		return false, true
	}
	switch expr.kind {
	case loopCollImport:
		if len(stack) >= maxReExports+1 || slices.Contains(stack, expr.ref) {
			return false, false
		}
		stack = append(stack, expr.ref)
		mod := modules[expr.ref.file]
		if mod == nil {
			return false, false
		}
		e, exists := mod.exports[expr.ref.name]
		if !exists || e.unstable {
			return false, false
		}
		if e.ref.file != "" {
			return f.evalLoopCollection(modules, &loopCollectionExpr{kind: loopCollImport, ref: e.ref}, stack, depth+1, out)
		}
		if e.loopColl != nil {
			return f.evalLoopCollection(modules, e.loopColl, stack, depth+1, out)
		}
		return false, false
	case loopCollSeq:
		for _, el := range expr.elements {
			if f.remaining < 0 {
				return false, false
			}
			if el.opaque {
				return false, false
			}
			if el.spread {
				eok, eOver := f.evalLoopCollection(modules, el.expr, stack, depth+1, out)
				if eOver || len(*out) > maxStaticListItems {
					return false, true
				}
				if !eok {
					return false, false
				}
				continue
			}
			if el.item == nil {
				return false, false
			}
			if len(*out) >= maxStaticListItems {
				return false, true
			}
			*out = append(*out, el.item)
		}
		return true, false
	case loopCollConcat:
		lok, lOver := f.evalLoopCollection(modules, expr.left, stack, depth+1, out)
		if lOver || len(*out) > maxStaticListItems {
			return false, true
		}
		if !lok {
			return false, false
		}
		rok, rOver := f.evalLoopCollection(modules, expr.right, stack, depth+1, out)
		if rOver || len(*out) > maxStaticListItems {
			return false, true
		}
		return rok, false
	default:
		return false, false
	}
}

func (f *moduleSummary) emitDictKeyTool(modules map[string]*moduleSummary, site model.Location, key string, serverKey serverInstanceKey, summary *dictKeyLoopSummary) bool {
	if !f.allowExpansion(128 + len(key) + len(site.Path)) {
		return false
	}
	siteCopy := site
	t := registration{
		ToolFact: model.ToolFact{
			DeclarationLocation: &siteCopy,
			SourceLocation:      &siteCopy,
			DescriptionResolved: true,
		},
		serverKey: serverKey,
	}
	t.Name = key
	name := key
	t.name = &name
	var fn *functionSummary
	if leaf := resolveDictKeyHandler(summary.handler, key, 0); leaf != nil && leaf.ref.name != "" {
		fn = resolveHandler(modules, leaf.ref)
	}
	if fn != nil {
		if !f.allowExpansion(fn.metadataBytes) {
			return false
		}
		t.SourceLocation = fn.location
		t.Parameters = slices.Clone(fn.params)
		t.body = fn.body
		t.parameterGaps()
	} else {
		t.ParametersIncomplete = true
		if f.allowExpansion(64 + len(site.Path)) {
			f.registrations = append(f.registrations, model.UnresolvedRegistration{
				Path: site.Path, Line: site.StartLine, Reason: "unresolved_handler",
			})
		}
	}
	applyDictKeyLoopMetadata(&t, summary, fn)
	f.tools = append(f.tools, t)
	f.materializedTools = true
	return true
}

func (f *moduleSummary) expandPendingDictKeyCalls(modules map[string]*moduleSummary) {
	for _, dc := range f.pendingDictKeyCalls {
		if f.remaining < 0 {
			return
		}
		summary, knownNonHelper := resolveDictKeyLoopTarget(modules, dc.helper, &f.remaining)
		if summary == nil {
			if knownNonHelper || !dc.helper.local {
				continue
			}
			reason := "unresolved_handler"
			if dc.loop {
				reason = "loop_registration"
			}
			appendModuleRegistrationGap(f, dc.site, reason)
			continue
		}
		if dc.loop {
			appendModuleRegistrationGap(f, dc.site, "loop_registration")
			continue
		}
		if dc.hasSplat {
			appendModuleRegistrationGap(f, dc.site, "unresolved_handler")
			continue
		}
		var serverArg, keyArg *dictKeyCallArg
		serverMatches, keyMatches := 0, 0
		for i := range dc.args {
			arg := &dc.args[i]
			if arg.keyword == summary.serverParam || (arg.keyword == "" && arg.pos == summary.serverParamPos) {
				serverArg = arg
				serverMatches++
			}
			if arg.keyword == summary.nameParam || (arg.keyword == "" && arg.pos == summary.nameParamPos) {
				keyArg = arg
				keyMatches++
			}
		}
		if serverMatches != 1 || keyMatches != 1 || serverArg == nil || keyArg == nil || !serverArg.hasServer {
			appendModuleRegistrationGap(f, dc.site, "unresolved_handler")
			continue
		}
		var serverKey serverInstanceKey
		if serverArg.serverConcrete {
			if serverArg.serverOrigin.kind == originConcrete {
				serverKey = serverArg.serverOrigin.instance
			}
		} else {
			if !serverArg.resolvedMatched {
				if dc.sdkLine != 0 {
					appendModuleRegistrationGap(f, dc.site, "unresolved_server_receiver")
				}
				continue
			}
			if !serverArg.resolvedAmbig {
				serverKey = serverArg.resolvedOwner
			}
		}
		if keyArg.litKey == nil {
			appendModuleRegistrationGap(f, dc.site, "computed_name")
			continue
		}
		if !f.emitDictKeyTool(modules, dc.site, *keyArg.litKey, serverKey, summary) {
			return
		}
	}
}

func (f *moduleSummary) expandPendingLoops(modules map[string]*moduleSummary) {
	f.expandPendingDictKeyCalls(modules)
	for _, loop := range f.pendingLoops {
		if f.remaining < 0 {
			return
		}
		siteCopy := loop.site
		emitGap := func() {
			if f.allowExpansion(64 + len(loop.site.Path)) {
				f.registrations = append(f.registrations, model.UnresolvedRegistration{
					Path: loop.site.Path, Line: loop.site.StartLine, Reason: "loop_registration",
				})
			}
		}
		if loop.dictKey != nil {
			spec := loop.dictKey
			if f.remaining < 0 {
				return
			}
			summary, knownNonHelper := resolveDictKeyLoopTarget(modules, spec.helper, &f.remaining)
			if summary == nil && knownNonHelper {
				continue
			}
			if summary == nil || !spec.matchesSummary(summary) {
				emitGap()
				continue
			}
			keys, ok := resolveStaticKeyDict(modules, f, spec.keys, nil, 0, &f.remaining)
			if !ok || len(keys) > maxStaticListItems {
				emitGap()
				continue
			}
			for _, key := range keys {
				if f.remaining < 0 || !f.emitDictKeyTool(modules, loop.site, key, loop.serverKey, summary) {
					return
				}
			}
			continue
		}
		if loop.isItems {
			hmap, ok := f.evalHandlerMap(modules, loop.mapExpr, nil, 0)
			if !ok || len(hmap) > maxStaticListItems {
				emitGap()
				continue
			}
			hasAmbig := false
			for _, k := range slices.Sorted(maps.Keys(hmap)) {
				if hmap[k].ambiguous || hmap[k].fn == nil {
					hasAmbig = true
					break
				}
			}
			if hasAmbig {
				emitGap()
				continue
			}
			for _, k := range slices.Sorted(maps.Keys(hmap)) {
				fn := hmap[k].fn
				if !f.allowExpansion(256 + fn.metadataBytes) {
					return
				}
				nameStr := fn.name
				if loop.useName {
					nameStr = k
				}
				t := registration{
					ToolFact: model.ToolFact{
						DeclarationLocation: &siteCopy,
						SourceLocation:      fn.location,
						Parameters:          slices.Clone(fn.params),
						DescriptionResolved: true,
					},
					body:      fn.body,
					serverKey: loop.serverKey,
				}
				if nameStr != "" {
					t.Name = nameStr
					t.name = &nameStr
				} else {
					f.registrations = append(f.registrations, model.UnresolvedRegistration{
						Path: siteCopy.Path, Line: siteCopy.StartLine, Reason: "computed_name",
					})
				}
				t.parameterGaps()
				if loop.inheritDoc {
					t.DeclaredDescription, t.DescriptionResolved = fn.doc, fn.docResolved
					if !fn.docResolved {
						t.gaps = append(t.gaps, "description")
					}
				}
				f.tools = append(f.tools, t)
				f.materializedTools = true
			}
			continue
		}
		var items []*loopSpecItem
		ok, overCap := f.evalLoopCollection(modules, loop.collExpr, nil, 0, &items)
		if !ok || overCap || len(items) > maxStaticListItems {
			emitGap()
			continue
		}
		for _, item := range items {
			if !f.allowExpansion(256 + item.metadataBytes) {
				return
			}
			fn := item.localFn
			if fn == nil && item.imported.file != "" {
				fn = resolveHandler(modules, item.imported)
			}
			t := registration{
				ToolFact: model.ToolFact{
					DeclarationLocation: &siteCopy,
					SourceLocation:      &siteCopy,
					DescriptionResolved: true,
				},
				serverKey: loop.serverKey,
			}
			if fn != nil {
				if !f.allowExpansion(fn.metadataBytes) {
					return
				}
				t.SourceLocation = fn.location
				t.Parameters = slices.Clone(fn.params)
				t.body = fn.body
				t.parameterGaps()
			} else {
				t.ParametersIncomplete = true
				f.registrations = append(f.registrations, model.UnresolvedRegistration{
					Path: siteCopy.Path, Line: siteCopy.StartLine, Reason: "unresolved_handler",
				})
			}
			switch {
			case loop.useName:
				switch {
				case item.name != nil:
					n := *item.name
					t.name, t.Name = &n, n
				case item.nameExpr != nil:
					t.pendingName = item.nameExpr
				default:
					f.registrations = append(f.registrations, model.UnresolvedRegistration{
						Path: siteCopy.Path, Line: siteCopy.StartLine, Reason: "computed_name",
					})
				}
			case fn != nil:
				n := fn.name
				t.name, t.Name = &n, n
			default:
				f.registrations = append(f.registrations, model.UnresolvedRegistration{
					Path: siteCopy.Path, Line: siteCopy.StartLine, Reason: "computed_name",
				})
			}
			switch {
			case loop.useDesc:
				switch {
				case item.desc != nil:
					t.DeclaredDescription, t.DescriptionResolved = item.desc, true
				case item.descExpr != nil:
					t.pendingDesc = item.descExpr
					t.DescriptionResolved = false
				case item.descUnresolved:
					t.DescriptionResolved = false
					t.gaps = append(t.gaps, "description")
				}
			case loop.inheritDoc && fn != nil:
				t.DeclaredDescription, t.DescriptionResolved = fn.doc, fn.docResolved
				if !fn.docResolved {
					t.gaps = append(t.gaps, "description")
				}
			}
			if loop.useTitle {
				switch {
				case item.title != nil:
					t.DeclaredTitle = item.title
				case item.titleExpr != nil:
					t.pendingTitle = item.titleExpr
					t.TitleOpaque = true
				case item.titleOpaque:
					t.TitleOpaque = true
					t.gaps = append(t.gaps, "title")
				}
			}
			if loop.useAnn && item.hasAnnotations {
				t.Annotations = item.annotations
				t.AnnotationTitleOpaque = item.annTitleOpaque
				t.pendingAnnTitle = item.annTitleExpr
				t.gaps = append(t.gaps, item.gaps...)
			}
			f.tools = append(f.tools, t)
			f.materializedTools = true
		}
	}
}

func applyDictKeyLoopMetadata(t *registration, summary *dictKeyLoopSummary, fn *functionSummary) {
	if t == nil || summary == nil {
		return
	}
	inheritDoc := func() {
		if fn == nil {
			return
		}
		t.DeclaredDescription, t.DescriptionResolved = fn.doc, fn.docResolved
		if !fn.docResolved {
			appendToolGap(t, "description")
		}
	}
	switch {
	case summary.desc.dynamic:
		t.DeclaredDescription, t.DescriptionResolved = nil, false
		appendToolGap(t, "description")
	case summary.desc.present && !summary.desc.none && summary.desc.expr != nil:
		t.DescriptionResolved = false
		t.pendingDesc = summary.desc.expr
	default:
		inheritDoc()
	}
	switch {
	case summary.title.dynamic:
		t.TitleOpaque = true
	case summary.title.present && !summary.title.none && summary.title.expr != nil:
		t.pendingTitle = summary.title.expr
	}
	if summary.annotations != nil {
		applyKwargsAnnotationSummary(t, summary.annotations)
	} else if summary.annotationsDynamic {
		applyDynamicKwargsAnnotations(t)
	}
}
