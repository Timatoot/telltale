package typescript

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

type toolDescSummary struct {
	name            *string
	nameExpr        *constExpr
	desc            *string
	descExpr        *constExpr
	descPresent     bool
	descUnresolved  bool
	title           *string
	titleExpr       *constExpr
	titleOpaque     bool
	annotations     *annotationSummary
	hasAnnotations  bool
	schemaExpr      *schemaExpr
	hasSchemaField  bool
	rawOutputSchema json.RawMessage
	configComplete  bool
	handlerRef      handlerRef
	hasHandler      bool
	identityRefs    []importRef
	location        model.Location
	metadataBytes   int
	manifestFact    *model.ToolFact
	manifestDecl    *model.Location
}

type toolListExprKind uint8

const (
	toolListItem toolListExprKind = iota
	toolListImport
	toolListArray
	toolListConcat
	toolListCall
	toolListListingCall
	toolListCallOrIdentity
	toolListUnion
	toolListCategoryMember
	toolListCategoryFlat
	toolListCategoryValues
	toolListManifest
)

type toolCategoryMapExport map[string]*toolListExpr

// schemaTableExport maps literal or constant tool names to their static input
// schemas for immutable lookup tables indexed inside registration loops.
type schemaTableExport map[string]*schemaExpr

type toolListElement struct {
	spread   bool
	expr     *toolListExpr
	opaque   bool
	location model.Location
}

type toolListExpr struct {
	kind         toolListExprKind
	desc         *toolDescSummary
	ref          importRef
	category     string
	identityRefs []importRef
	elements     []toolListElement
	parts        []*toolListExpr
	opaque       bool
	location     model.Location
	manifest     *manifestData
}

type pendingListing struct {
	site          model.Location
	instance      serverInstanceKey
	expr          *toolListExpr
	manualJSONRPC bool
}

type handlerMapEntry struct {
	key        string
	keyExpr    *constExpr
	handler    handlerRef
	hasHandler bool
	spread     *handlerMapExpr
	opaque     bool
}

type handlerMapExprKind uint8

const (
	handlerMapLiteral handlerMapExprKind = iota
	handlerMapImport
)

type handlerMapExpr struct {
	kind    handlerMapExprKind
	ref     importRef
	entries []handlerMapEntry
}

type dispatchArgKind uint8

const (
	dispatchArgNone dispatchArgKind = iota
	dispatchArgReqName
	dispatchArgReqArgs
	dispatchArgRequest
	dispatchArgParam
)

type paramBranches struct {
	paramPos int
	branches map[string]*model.Location
	pending  []pendingBranch
}

type tableDispatch struct {
	keyKind        dispatchArgKind
	keyPos         int
	hasReqFwd      bool
	reqFwdFromPos  int
	toReqPos       int
	hasReqArgs     bool
	reqArgsFromPos int
	toReqArgs      int
	reqArgsAmbig   bool
	paramFwds      []paramForward
	tableExpr      *handlerMapExpr
	callSpan       model.Location
}

type delegateMode uint8

const (
	delegateRequest delegateMode = iota + 1
	delegateNameArgs
)

type paramForward struct {
	from int // 0 => req.params.name (when isName) or req.params.arguments (when isArgs); 1+ => formal param pos
	to   int // 1-based callee arg pos
}

type routerDelegate struct {
	callee         handlerRef
	hasReqFwd      bool
	toReqPos       int
	hasReqName     bool
	reqNameFromPos int
	toReqName      int
	hasReqArgs     bool
	reqArgsFromPos int
	toReqArgs      int
	paramFwds      []paramForward
	callSpan       model.Location
}

type dispatchLookupBinding struct {
	owner     uintptr
	keyKind   dispatchArgKind
	keyPos    int
	tableNode *sitter.Node
}

type loopBodyField uint8

const (
	loopFieldNone loopBodyField = iota
	loopFieldName
	loopFieldDescription
	loopFieldTitle
	loopFieldSchema
	loopFieldAnnotations
	loopFieldHandler
	loopFieldWhole
)

type loopBindingUse uint8

const (
	loopBindingUnused loopBindingUse = iota
	loopBindingHandler
	loopBindingSchema
	loopBindingMetadata
)

type loopBinding struct {
	name        string
	keyField    string
	use         loopBindingUse
	handlerMap  *handlerMapExpr
	schemaRef   importRef
	schemaTable schemaTableExport
}

type loopHandlerWrapKind uint8

const (
	loopWrapDirect loopHandlerWrapKind = iota
	loopWrapCall
	loopWrapForwardingCallback
)

type loopHandlerPlan struct {
	wrapKind     loopHandlerWrapKind
	innerBinding string
	innerField   bool
	innerPos     int
	wrapperBody  *handlerBody
}

type loopBindingDraft struct {
	name      string
	keyField  string
	tableNode *sitter.Node
	use       loopBindingUse
}

type loopWrapperDraft struct {
	kind      loopHandlerWrapKind
	node      *sitter.Node
	innerNode *sitter.Node
}

type loopParseDraft struct {
	ctx       *staticLoopCtx
	bindings  []*loopBindingDraft
	innerPlan loopHandlerPlan
	wrapper   *loopWrapperDraft
}

type loopRegSpec struct {
	method      string
	hasDesc     bool
	hasTitle    bool
	hasSchema   bool
	hasAnn      bool
	hasConfig   bool
	wholeObject bool

	arg1IsSchema        bool
	schemaKey           string
	configWholeExcluded []string
	staticDesc          *string
	descDefault         *string
	staticTitle         *string
	titleDefault        *string
	staticAnn           *annotationSummary
	staticSchema        *schemaExpr
	hasOutputSchema     bool
	staticOutputSchema  json.RawMessage

	bindings                  []loopBinding
	handlerPlan               loopHandlerPlan
	schemaBinding             string
	annotationsTitleFromTitle bool
	invalid                   bool
	// draft carries CST pointers only between registrationCall and
	// extractRegistration; finalizeLoopSpec clears it before publication.
	draft *loopParseDraft
}

type pendingLoopReg struct {
	site     model.Location
	listExpr *toolListExpr
	spec     loopRegSpec
}

type staticLoopCtx struct {
	node          *sitter.Node
	listNode      *sitter.Node
	itemVar       string
	destructured  map[string]loopBodyField
	bodyNode      *sitter.Node
	bindingDrafts map[string]*loopBindingDraft
}

func (f *sourceFile) nodeHandlerRef(n *sitter.Node) (handlerRef, bool) {
	n = unwrapExpr(n)
	if n == nil {
		return handlerRef{}, false
	}
	if isFunction(n) {
		return handlerRef{body: f.body(n)}, true
	}
	if ref, ok := f.nodeHandlers[n.Id()]; ok {
		if !handlerRefEmpty(ref) {
			return ref, true
		}
	}
	resolved, imp, _ := f.resolveConstOrImport(n, constTrail{})
	if imp.file != "" {
		return handlerRef{imported: imp}, true
	}
	if resolved != nil {
		if isFunction(resolved) {
			return handlerRef{body: f.body(resolved)}, true
		}
		if ref, ok := f.nodeHandlers[resolved.Id()]; ok && !handlerRefEmpty(ref) {
			return ref, true
		}
	}
	return handlerRef{}, false
}

func (f *sourceFile) buildToolDesc(n *sitter.Node, trail constTrail, depth int, requireName bool) *toolDescSummary {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	n, identityRefs := f.unwrapToolValue(n, true, true)
	if kind(n) != "object" || f.mutated[n.Id()] {
		return nil
	}
	obj := f.object(n)
	nameNode := obj.values["name"]
	if requireName && nameNode == nil {
		return nil
	}
	desc := &toolDescSummary{
		configComplete: obj.complete,
		identityRefs:   identityRefs,
		location:       *f.location(n),
	}
	if nameNode != nil {
		if s := f.constString(nameNode); s != nil {
			desc.name = s
			desc.metadataBytes += len(*s)
		} else if ce := f.buildToolNameExpr(nameNode, trail, depth+1, false); ce != nil {
			desc.nameExpr = ce
		}
	}
	if descNode := obj.values["description"]; descNode != nil {
		desc.descPresent = true
		if s := f.constString(descNode); s != nil {
			desc.desc = s
			desc.metadataBytes += len(*s)
		} else if ce := f.buildConstExpr(descNode, trail, depth+1, false); ce != nil {
			desc.descExpr = ce
		} else {
			desc.descUnresolved = true
		}
	} else if !obj.complete {
		desc.descUnresolved = true
	}
	if titleNode := obj.values["title"]; titleNode != nil {
		if s := f.constString(titleNode); s != nil {
			desc.title = s
			desc.metadataBytes += len(*s)
		} else if ce := f.buildConstExpr(titleNode, trail, depth+1, false); ce != nil {
			desc.titleExpr = ce
		} else {
			desc.titleOpaque = true
		}
	} else if !obj.complete {
		desc.titleOpaque = true
	}
	if annNode := obj.values["annotations"]; annNode != nil {
		desc.hasAnnotations = true
		desc.annotations = f.summarizeAnnotations(f.constantValue(annNode))
	} else if !obj.complete {
		desc.hasAnnotations = true
		desc.annotations = &annotationSummary{
			titleOpaque: true,
			unresolved:  []string{"annotation:title", "annotation:readOnlyHint", "annotation:destructiveHint", "annotation:openWorldHint"},
		}
	}
	var schemaNode *sitter.Node
	for _, key := range []string{"inputSchema", "schema", "parameters", "params", "shape"} {
		if v := obj.values[key]; v != nil {
			schemaNode = v
			break
		}
	}
	if schemaNode != nil {
		desc.hasSchemaField = true
		desc.schemaExpr = f.buildSchemaExpr(schemaNode, trail, depth+1, false)
	}
	if outputNode := obj.values["outputSchema"]; outputNode != nil {
		desc.rawOutputSchema = f.captureRawJSONSchema(outputNode)
	}
	if hr, ok := f.descriptorHandlerRef(obj, trail, depth); ok {
		desc.handlerRef = hr
		desc.hasHandler = true
	}
	desc.metadataBytes += 128
	f.remaining -= desc.metadataBytes
	if f.remaining < 0 {
		return nil
	}
	return desc
}

var descriptorHandlerFields = []string{"handler", "execute", "callback", "fn", "run", "call", "createHandler"}

func (f *sourceFile) descriptorHandlerRef(obj fields, trail constTrail, depth int) (handlerRef, bool) {
	for _, key := range descriptorHandlerFields {
		v := obj.values[key]
		if v == nil {
			continue
		}
		if key == "createHandler" {
			return f.createHandlerRef(v, depth+1)
		}
		return f.nodeHandlerRef(v)
	}
	return handlerRef{}, false
}

func descriptorHandlerNode(obj fields) *sitter.Node {
	for _, key := range descriptorHandlerFields {
		if v := obj.values[key]; v != nil {
			return v
		}
	}
	return nil
}

// returnedHandlerBody resolves a single factory function whose body returns
// exactly one inner handler function.
func (f *sourceFile) returnedHandlerBody(fn *sitter.Node, depth int) (*handlerBody, bool) {
	if fn == nil || depth > maxConstDepth || f.remaining < 0 || f.mutatedFns[fn.Id()] || f.mutated[fn.Id()] {
		return nil, false
	}
	returns, ok := f.functionReturnExprs(fn)
	if !ok || len(returns) != 1 {
		return nil, false
	}
	ret := unwrapExpr(returns[0])
	if isFunction(ret) {
		if f.mutated[ret.Id()] || f.mutatedFns[ret.Id()] {
			return nil, false
		}
		f.remaining -= 32
		if f.remaining < 0 {
			return nil, false
		}
		return f.body(ret), true
	}
	if resolved := unwrapExpr(f.constantValue(ret)); isFunction(resolved) {
		if f.mutated[resolved.Id()] || f.mutatedFns[resolved.Id()] {
			return nil, false
		}
		return f.body(resolved), true
	}
	if kind(ret) == "call_expression" {
		callee := unwrapExpr(ret.ChildByFieldName("function"))
		if target := f.resolveProjectionFunction(callee); target != nil {
			return f.returnedHandlerBody(target, depth+1)
		}
	}
	return nil, false
}

// createHandlerRef resolves a `createHandler` property pointing at a local or
// imported factory whose body returns the inner handler function.
func (f *sourceFile) createHandlerRef(n *sitter.Node, depth int) (handlerRef, bool) {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return handlerRef{}, false
	}
	u := unwrapExpr(n)
	if kind(u) == "call_expression" {
		fn := unwrapExpr(u.ChildByFieldName("function"))
		if fn == nil {
			return handlerRef{}, false
		}
		u = fn
	}
	resolved, ref, _ := f.resolveConstOrImport(u, constTrail{})
	if ref.file != "" && ref.name != "" && ref.name != "*" {
		if f.isMutatedImport(ref) {
			return handlerRef{}, false
		}
		f.remaining -= 32 + len(ref.name)
		if f.remaining < 0 {
			return handlerRef{}, false
		}
		return handlerRef{imported: ref, returnedHandler: true}, true
	}
	fn := f.resolveProjectionFunction(u)
	if fn == nil && resolved != nil && isFunction(unwrapExpr(resolved)) {
		fn = unwrapExpr(resolved)
	}
	if fn == nil {
		return handlerRef{}, false
	}
	body, ok := f.returnedHandlerBody(fn, depth)
	if !ok || body == nil {
		return handlerRef{}, false
	}
	return handlerRef{body: body}, true
}

func (f *sourceFile) materializeHandlerReturnExports() {
	if f.remaining < 0 {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportWrapperCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportWrapperCandidates[name]
		if cand.fnNode == nil || !isFunction(cand.fnNode) {
			continue
		}
		body, ok := f.returnedHandlerBody(cand.fnNode, 0)
		if !ok || body == nil {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.handlerReturnExports == nil {
			f.handlerReturnExports = make(map[string]*handlerBody)
		}
		f.handlerReturnExports[name] = body
	}
}

func (m *moduleSummary) resolveHandlerReturnExport(index moduleIndex, ref importRef, stack []importRef) (*handlerBody, bool) {
	m.remaining -= 16
	if m.remaining < 0 || ref.file == "" || ref.name == "" || ref.name == "*" {
		return nil, false
	}
	if len(stack) >= 5 || slices.Contains(stack, ref) {
		return nil, false
	}
	stack = append(stack, ref)
	mod := index[ref.file]
	if mod == nil {
		return nil, false
	}
	if body, ok := mod.handlerReturnExports[ref.name]; ok && body != nil {
		return body, true
	}
	if target, ok := mod.exports[ref.name]; ok {
		if target.imported.file != "" {
			return m.resolveHandlerReturnExport(index, target.imported, stack)
		}
		return nil, false
	}
	if ref.name == "default" {
		return nil, false
	}
	var found *handlerBody
	for _, file := range mod.stars {
		body, ok := m.resolveHandlerReturnExport(index, importRef{file: file, name: ref.name}, stack)
		if m.remaining < 0 {
			return nil, false
		}
		if !ok || body == nil {
			continue
		}
		if found != nil && found != body {
			return nil, false
		}
		found = body
	}
	return found, found != nil
}

func (f *sourceFile) buildToolListExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *toolListExpr {
	return f.buildToolListExprInClass(n, trail, depth, forExport, 0)
}

func (f *sourceFile) buildToolListExprInClass(n *sitter.Node, trail constTrail, depth int, forExport bool, classID uint64) *toolListExpr {
	if depth > maxToolListDepth || f.remaining < 0 || n == nil {
		return nil
	}
	if classID == 0 {
		classID = f.enclosingClassID(n)
	}
	loc := *f.location(n)
	if data := f.manifestExprData(n); data != nil {
		f.remaining -= 32 + len(data.path)
		return &toolListExpr{kind: toolListManifest, manifest: data, location: loc}
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" {
		if f.isMutatedImport(ref) {
			return nil
		}
		f.remaining -= 32 + len(ref.name)
		return &toolListExpr{kind: toolListImport, ref: ref, location: loc}
	}
	if resolved == nil || f.mutated[resolved.Id()] {
		return nil
	}
	switch kind(resolved) {
	case "member_expression":
		if data := f.manifestExprData(resolved); data != nil {
			f.remaining -= 32 + len(data.path)
			return &toolListExpr{kind: toolListManifest, manifest: data, location: loc}
		}
		if fieldExpr := f.buildClassFieldToolList(resolved, nextTrail, depth, forExport, classID); fieldExpr != nil {
			return fieldExpr
		}
		if iref := f.importRefs[resolved.Id()]; iref.file != "" && !f.isMutatedImport(iref) {
			f.remaining -= 32 + len(iref.name)
			return &toolListExpr{kind: toolListImport, ref: iref, location: loc}
		}
		if prop := f.text(resolved.ChildByFieldName("property")); prop != "" {
			if ref, ok := f.categoryMapRefForObject(resolved.ChildByFieldName("object"), nextTrail); ok {
				f.remaining -= 32 + len(prop)
				if f.remaining < 0 {
					return nil
				}
				return &toolListExpr{kind: toolListCategoryMember, ref: ref, category: prop, location: loc}
			}
		}
		return nil
	case "array":
		var elements []toolListElement
		for child := range children(resolved) {
			if f.remaining < 0 {
				return nil
			}
			elemLoc := *f.location(child)
			if len(elements) >= maxStaticListItems {
				return &toolListExpr{kind: toolListArray, opaque: true, location: loc}
			}
			if child.Kind() == "spread_element" {
				sub := f.buildToolListExprInClass(first(child), nextTrail, depth+1, false, classID)
				if sub == nil {
					elements = append(elements, toolListElement{spread: true, opaque: true, location: elemLoc})
				} else {
					elements = append(elements, toolListElement{spread: true, expr: sub, location: elemLoc})
				}
				continue
			}
			sub := f.buildToolListExprInClass(child, nextTrail, depth+1, false, classID)
			if sub == nil {
				elements = append(elements, toolListElement{opaque: true, location: elemLoc})
			} else {
				elements = append(elements, toolListElement{expr: sub, location: elemLoc})
			}
		}
		f.remaining -= 32 + len(elements)*16
		return &toolListExpr{kind: toolListArray, elements: elements, location: loc}
	case "ternary_expression":
		consequence := resolved.ChildByFieldName("consequence")
		alternative := resolved.ChildByFieldName("alternative")
		if consequence == nil || alternative == nil {
			return nil
		}
		left := f.buildToolListExprInClass(consequence, nextTrail, depth+1, forExport, classID)
		right := f.buildToolListExprInClass(alternative, nextTrail, depth+1, forExport, classID)
		if left == nil && right == nil {
			return nil
		}
		f.remaining -= 32
		if f.remaining < 0 {
			return nil
		}
		return &toolListExpr{kind: toolListUnion, parts: []*toolListExpr{left, right}, location: loc}
	case "call_expression":
		return f.buildCallToolListExpr(resolved, nextTrail, depth, forExport, classID, loc)
	default:
		unwrapped := f.unwrapConstObj(resolved)
		if kind(unwrapped) == "object" && !f.mutated[unwrapped.Id()] {
			if desc := f.buildToolDesc(unwrapped, nextTrail, min(depth+1, maxConstDepth-1), forExport); desc != nil {
				return &toolListExpr{kind: toolListItem, desc: desc, location: loc, identityRefs: desc.identityRefs}
			}
		}
		return nil
	}
}

func (f *sourceFile) categoryMapRefForObject(objNode *sitter.Node, trail constTrail) (importRef, bool) {
	if objNode == nil {
		return importRef{}, false
	}
	u := unwrapExpr(objNode)
	if u == nil {
		return importRef{}, false
	}
	if ref := f.importRefs[u.Id()]; ref.file != "" && ref.name != "" && ref.name != "*" {
		if f.isMutatedImport(ref) {
			return importRef{}, false
		}
		return ref, true
	}
	resolved, ref, _ := f.resolveConstOrImport(u, trail)
	if ref.file != "" && ref.name != "" && ref.name != "*" {
		if f.isMutatedImport(ref) {
			return importRef{}, false
		}
		return ref, true
	}
	if kind(u) == "identifier" || kind(u) == "shorthand_property_identifier" {
		name := f.text(u)
		if name == "" {
			return importRef{}, false
		}
		if _, ok := f.toolCategoryExports[name]; ok {
			if localRef := (importRef{file: f.path, name: name}); !f.isMutatedImport(localRef) {
				return localRef, true
			}
			return importRef{}, false
		}
		return importRef{}, false
	}
	if kind(u) == "member_expression" && resolved != nil {
		if ref := f.importRefs[resolved.Id()]; ref.file != "" && ref.name != "" && ref.name != "*" {
			if !f.isMutatedImport(ref) {
				return ref, true
			}
		}
	}
	return importRef{}, false
}

func countToolListExprItems(expr *toolListExpr) (int, bool) {
	if expr == nil || expr.opaque {
		return 0, false
	}
	switch expr.kind {
	case toolListItem:
		return 1, true
	case toolListArray:
		total := 0
		for _, el := range expr.elements {
			if el.opaque || el.expr == nil {
				return total, false
			}
			n, exact := countToolListExprItems(el.expr)
			total += n
			if !exact {
				return total, false
			}
		}
		return total, true
	case toolListConcat, toolListUnion:
		total := 0
		for _, part := range expr.parts {
			n, exact := countToolListExprItems(part)
			total += n
			if !exact {
				return total, false
			}
		}
		return total, true
	case toolListManifest:
		if expr.manifest == nil {
			return 0, false
		}
		return len(expr.manifest.tools), true
	default:
		return 0, false
	}
}

func (f *sourceFile) looksLikeCategoryValue(n *sitter.Node, depth int) bool {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return false
	}
	resolved := unwrapExpr(f.constantValue(n))
	if resolved == nil {
		switch kind(unwrapExpr(n)) {
		case "identifier", "member_expression", "call_expression":
			return true
		default:
			return false
		}
	}
	switch kind(resolved) {
	case "array", "ternary_expression", "member_expression", "identifier":
		return true
	case "call_expression":
		if f.objectFreezeCalls[resolved.Id()] {
			return f.looksLikeCategoryValue(onlyArgument(resolved.ChildByFieldName("arguments")), depth+1)
		}
		return true
	default:
		return false
	}
}

func (f *sourceFile) materializeToolCategoryExports() {
	if f.remaining < 0 {
		return
	}
	if f.toolCategoryExports == nil {
		f.toolCategoryExports = make(map[string]toolCategoryMapExport)
	}
	type categoryCandidate struct {
		name    string
		entries []computedObjectField
	}
	var candidates []categoryCandidate
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node == nil || cand.imported.file != "" || f.mutated[cand.node.Id()] {
			continue
		}
		resolved, _ := f.unwrapToolValue(f.constantValue(cand.node), false, false)
		resolved = unwrapExpr(resolved)
		if kind(resolved) != "object" || f.mutated[resolved.Id()] {
			continue
		}
		entries, ok := f.objectWithComputedKeys(resolved, constTrail{}, 0)
		if !ok || len(entries) == 0 || len(entries) > 64 {
			continue
		}
		hasCategoryValue := false
		for _, entry := range entries {
			if entry.key != "" && entry.keyExpr == nil && f.looksLikeCategoryValue(entry.value, 0) {
				hasCategoryValue = true
				break
			}
		}
		if !hasCategoryValue {
			continue
		}
		candidates = append(candidates, categoryCandidate{name: name, entries: entries})
		// Reserve the name so self/forward category references can be deferred.
		f.toolCategoryExports[name] = make(toolCategoryMapExport)
	}
	for _, cand := range candidates {
		if f.remaining < 0 {
			return
		}
		entries := cand.entries
		catMap := make(toolCategoryMapExport, len(entries))
		valid := true
		total := 0
		for _, entry := range entries {
			if f.remaining < 0 {
				return
			}
			if entry.key == "" || entry.keyExpr != nil {
				valid = false
				break
			}
			expr := f.buildToolListExprInClass(entry.value, constTrail{}, 1, false, 0)
			if expr == nil || expr.kind == toolListItem || expr.opaque {
				valid = false
				break
			}
			count, exact := countToolListExprItems(expr)
			if exact {
				if total+count > maxStaticListItems {
					valid = false
					break
				}
				total += count
			}
			catMap[entry.key] = expr
		}
		if !valid {
			delete(f.toolCategoryExports, cand.name)
			continue
		}
		f.remaining -= 32 + len(cand.name) + len(entries)*16
		if f.remaining < 0 {
			return
		}
		f.toolCategoryExports[cand.name] = catMap
	}
}

func (f *sourceFile) materializeToolExports() {
	f.materializeHandlerReturnExports()
	f.materializeToolCategoryExports()
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node != nil && f.mutated[cand.node.Id()] {
			continue
		}
		var expr *toolListExpr
		if cand.node != nil {
			expr = f.buildToolListExpr(cand.node, constTrail{}, 0, true)
		} else if cand.imported.file != "" && !f.isMutatedImport(cand.imported) {
			expr = &toolListExpr{kind: toolListImport, ref: cand.imported}
		}
		if expr == nil {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.toolListExports == nil {
			f.toolListExports = make(map[string]*toolListExpr)
		}
		f.toolListExports[name] = expr
	}
	f.materializeFunctionToolExports()
}

type evaluatedToolItem struct {
	desc *toolDescSummary
	site model.Location
}

// evalToolList expands a tool list expression into individual tool descriptors.
// Returns (items, complete, overCap, failedSites).
func (m *moduleSummary) evalToolList(index moduleIndex, expr *toolListExpr, stack []importRef, depth int, out *[]evaluatedToolItem, failed *[]model.Location, requireArray bool) (ok bool, overCap bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 16 || expr == nil {
		return false, false
	}
	if expr.opaque {
		return false, true
	}
	if len(expr.identityRefs) > 0 && !m.identityRefsValid(index, expr.identityRefs) {
		return false, false
	}
	switch expr.kind {
	case toolListItem:
		if requireArray || expr.desc == nil {
			return false, false
		}
		if len(expr.desc.identityRefs) > 0 && !m.identityRefsValid(index, expr.desc.identityRefs) {
			return false, false
		}
		if len(*out) >= maxStaticListItems {
			return false, true
		}
		*out = append(*out, evaluatedToolItem{desc: expr.desc, site: expr.location})
		return true, false
	case toolListImport:
		mod := index[expr.ref.file]
		if mod == nil || len(stack) >= maxRouterDepth+1 || slices.Contains(stack, expr.ref) {
			return false, false
		}
		stack = append(stack, expr.ref)
		if target, exists := mod.toolListExports[expr.ref.name]; exists {
			return m.evalToolList(index, target, stack, depth+1, out, failed, requireArray)
		}
		if expr.ref.name == "default" || expr.ref.name == "" {
			return false, false
		}
		var found *toolListExpr
		for _, star := range mod.stars {
			cand := &toolListExpr{kind: toolListImport, ref: importRef{file: star, name: expr.ref.name}, location: expr.location}
			var probe []evaluatedToolItem
			var probeFail []model.Location
			pok, pOver := m.evalToolList(index, cand, stack, depth+1, &probe, &probeFail, requireArray)
			if m.remaining < 0 {
				return false, false
			}
			if pOver {
				return false, true
			}
			if pok {
				if found != nil {
					return false, false
				}
				found = cand
			}
		}
		if found == nil {
			return false, false
		}
		return m.evalToolList(index, found, stack, depth+1, out, failed, requireArray)
	case toolListArray:
		allOK := true
		for _, el := range expr.elements {
			if m.remaining < 0 {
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
			eok, eOver := m.evalToolList(index, el.expr, stack, depth+1, out, failed, el.spread)
			if eOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !eok {
				allOK = false
				if failed != nil {
					*failed = append(*failed, el.location)
				}
			} else if !el.spread && len(*out) == before+1 && el.location.Path != "" {
				(*out)[before].site = el.location
			}
		}
		return allOK, false
	case toolListConcat:
		for _, part := range expr.parts {
			if m.remaining < 0 {
				return false, false
			}
			pok, pOver := m.evalToolList(index, part, stack, depth+1, out, failed, false)
			if pOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !pok {
				return false, false
			}
		}
		return true, false
	case toolListUnion:
		allOK := true
		seenNames := make(map[string]bool)
		seenLocations := make(map[model.Location]bool)
		for _, part := range expr.parts {
			if m.remaining < 0 {
				return false, false
			}
			if part == nil {
				allOK = false
				continue
			}
			start := len(*out)
			failedBefore := 0
			if failed != nil {
				failedBefore = len(*failed)
			}
			pok, pOver := m.evalToolList(index, part, stack, depth+1, out, failed, requireArray)
			if pOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !pok {
				allOK = false
				if failed != nil && len(*failed) == failedBefore {
					*failed = append(*failed, part.location)
				}
			}
			added := (*out)[start:]
			kept := added[:0]
			for _, item := range added {
				if item.desc == nil {
					kept = append(kept, item)
					continue
				}
				if item.desc.name != nil && *item.desc.name != "" {
					if seenNames[*item.desc.name] {
						continue
					}
					seenNames[*item.desc.name] = true
				} else {
					if seenLocations[item.desc.location] {
						continue
					}
					seenLocations[item.desc.location] = true
				}
				kept = append(kept, item)
			}
			*out = append((*out)[:start], kept...)
		}
		return allOK, false
	case toolListCall, toolListListingCall:
		listing := expr.kind == toolListListingCall
		target, ok := m.resolveToolFnExport(index, expr.ref, listing, stack, depth+1)
		if !ok || target == nil {
			return false, false
		}
		nextStack := make([]importRef, len(stack), len(stack)+1)
		copy(nextStack, stack)
		nextStack = append(nextStack, expr.ref)
		return m.evalToolList(index, target, nextStack, depth+1, out, failed, requireArray || listing)
	case toolListCallOrIdentity:
		if len(expr.parts) != 2 {
			return false, false
		}
		if m.isIdentityHelperExport(index, expr.ref, nil, 0) {
			return m.evalToolList(index, expr.parts[0], stack, depth+1, out, failed, requireArray)
		}
		return m.evalToolList(index, expr.parts[1], stack, depth+1, out, failed, requireArray)
	case toolListCategoryMember:
		catMap, nextStack, ok := m.evalToolCategoryMap(index, expr.ref, stack, depth+1)
		if !ok {
			return false, false
		}
		member := catMap[expr.category]
		if member == nil {
			return false, false
		}
		return m.evalToolList(index, member, nextStack, depth+1, out, failed, requireArray)
	case toolListCategoryFlat:
		catMap, nextStack, ok := m.evalToolCategoryMap(index, expr.ref, stack, depth+1)
		if !ok {
			return false, false
		}
		allOK := true
		for _, category := range slices.Sorted(maps.Keys(catMap)) {
			if m.remaining < 0 {
				return false, false
			}
			member := catMap[category]
			if member == nil {
				allOK = false
				continue
			}
			pok, pOver := m.evalToolList(index, member, nextStack, depth+1, out, failed, false)
			if pOver || len(*out) > maxStaticListItems {
				return false, true
			}
			if !pok {
				allOK = false
			}
		}
		return allOK, false
	case toolListManifest:
		if expr.manifest == nil {
			return false, false
		}
		for i := range expr.manifest.tools {
			if m.remaining < 0 {
				return false, false
			}
			if len(*out) >= maxStaticListItems {
				return false, true
			}
			fact := expr.manifest.tools[i]
			desc := manifestToolDesc(&fact)
			if desc == nil {
				return false, false
			}
			*out = append(*out, evaluatedToolItem{desc: desc, site: expr.location})
		}
		return true, false
	default:
		return false, false
	}
}

func (m *moduleSummary) evalToolCategoryMap(index moduleIndex, ref importRef, stack []importRef, depth int) (toolCategoryMapExport, []importRef, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > maxRouterDepth || ref.file == "" || ref.name == "" || ref.name == "*" {
		return nil, nil, false
	}
	if slices.Contains(stack, ref) {
		return nil, nil, false
	}
	next := make([]importRef, len(stack), len(stack)+1)
	copy(next, stack)
	next = append(next, ref)
	mod := index[ref.file]
	if mod == nil {
		return nil, nil, false
	}
	if catMap, ok := mod.toolCategoryExports[ref.name]; ok && len(catMap) > 0 {
		return catMap, next, true
	}
	if target, ok := mod.exports[ref.name]; ok {
		if target.imported.file != "" {
			return m.evalToolCategoryMap(index, target.imported, next, depth+1)
		}
		return nil, nil, false
	}
	if ref.name == "default" {
		return nil, nil, false
	}
	var found toolCategoryMapExport
	var foundNext []importRef
	foundCount := 0
	for _, star := range mod.stars {
		catMap, probeNext, ok := m.evalToolCategoryMap(index, importRef{file: star, name: ref.name}, next, depth+1)
		if m.remaining < 0 {
			return nil, nil, false
		}
		if !ok || len(catMap) == 0 {
			continue
		}
		foundCount++
		if foundCount > 1 {
			return nil, nil, false
		}
		found = catMap
		foundNext = probeNext
	}
	if foundCount == 1 {
		return found, foundNext, true
	}
	return nil, nil, false
}

func (m *moduleSummary) resolveToolFnExport(index moduleIndex, ref importRef, listing bool, stack []importRef, depth int) (*toolListExpr, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 16 {
		return nil, false
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= maxRouterDepth+1 || slices.Contains(stack, ref) {
		return nil, false
	}
	var target *toolListExpr
	if listing {
		target = mod.fnListingExports[ref.name]
	} else {
		target = mod.fnToolExports[ref.name]
	}
	if target != nil {
		return target, true
	}
	if ref.name == "default" || ref.name == "" {
		return nil, false
	}
	var found *toolListExpr
	next := make([]importRef, len(stack), len(stack)+1)
	copy(next, stack)
	next = append(next, ref)
	for _, star := range mod.stars {
		t, ok := m.resolveToolFnExport(index, importRef{file: star, name: ref.name}, listing, next, depth+1)
		if m.remaining < 0 {
			return nil, false
		}
		if ok && t != nil {
			if found != nil {
				return nil, false
			}
			found = t
		}
	}
	return found, found != nil
}

func (f *sourceFile) isSimpleInlineListingArray(array *sitter.Node) bool {
	if kind(array) != "array" {
		return false
	}
	for orig := range children(array) {
		if orig.Kind() == "spread_element" {
			return false
		}
		resolved, ref, _ := f.resolveConstOrImport(orig, constTrail{})
		if ref.file != "" {
			return false
		}
		if kind(orig) == "call_expression" || kind(resolved) == "call_expression" {
			return false
		}
		if kind(resolved) == "member_expression" && f.importRefs[resolved.Id()].file != "" {
			return false
		}
		if kind(resolved) == "ternary_expression" {
			return false
		}
	}
	return true
}

func (m *moduleSummary) materializeToolFromDesc(desc *toolDescSummary, site model.Location, instance serverInstanceKey, isListing bool, spec *loopRegSpec) {
	if m.remaining < 0 || desc == nil {
		return
	}
	m.remaining -= 256 + desc.metadataBytes
	if m.remaining < 0 {
		return
	}
	if desc.manifestFact != nil {
		toolIdx := len(m.result.Tools)
		fact := *desc.manifestFact
		fact.DeclarationLocation = cloneLocation(desc.manifestDecl)
		if fact.DeclarationLocation == nil {
			fact.DeclarationLocation = cloneLocation(&site)
		}
		fact.SourceLocation = nil
		fact.Parameters = slices.Clone(fact.Parameters)
		fact.RawInputSchema = slices.Clone(fact.RawInputSchema)
		fact.RawOutputSchema = slices.Clone(fact.RawOutputSchema)
		fact.ServerID = tsServerGroupID(instance, m.path)
		fact.ToolID = model.ToolIDForLanguage(m.lang, m.path, &fact.Name, toolIdx+1)
		if isListing {
			if m.listings == nil {
				m.listings = make(map[int]dispatchKey)
			}
			m.listings[toolIdx] = dispatchKey{instance: instance, name: fact.Name}
			if m.manifestToolIndices == nil {
				m.manifestToolIndices = make(map[int]bool)
			}
			m.manifestToolIndices[toolIdx] = true
		}
		m.result.Tools = append(m.result.Tools, fact)
		m.materializedTools = true
		return
	}
	siteCopy := site
	toolIdx := len(m.result.Tools)
	t := model.ToolFact{
		DeclarationLocation: &siteCopy,
		SourceLocation:      &siteCopy,
		DescriptionResolved: true,
		ServerID:            tsServerGroupID(instance, m.path),
	}
	switch {
	case desc.name != nil:
		t.Name = *desc.name
	case desc.nameExpr != nil:
		if m.pendingToolNames == nil {
			m.pendingToolNames = make(map[int]*constExpr)
		}
		m.pendingToolNames[toolIdx] = desc.nameExpr
	default:
		if m.unresolvedToolNames == nil {
			m.unresolvedToolNames = make(map[int]bool)
		}
		m.unresolvedToolNames[toolIdx] = true
		m.remaining -= 64 + len(site.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: site.Path, Line: site.StartLine, Reason: "computed_name",
		})
	}
	// Temporary unique ID; recomputeToolIDs will assign final deterministic IDs.
	t.ToolID = model.ToolIDForLanguage(m.lang, m.path, desc.name, toolIdx+1)

	excluded := func(k string) bool { return spec != nil && slices.Contains(spec.configWholeExcluded, k) }

	useDesc := isListing || spec == nil || spec.hasDesc || spec.hasConfig || spec.wholeObject
	if spec != nil && spec.staticDesc != nil {
		s := *spec.staticDesc
		t.DeclaredDescription = &s
		t.DescriptionResolved = true
	} else if useDesc && !excluded("description") {
		switch {
		case desc.desc != nil:
			t.DeclaredDescription = desc.desc
			t.DescriptionResolved = true
		case desc.descExpr != nil:
			t.DescriptionResolved = false
			m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: "description", expr: desc.descExpr})
		case desc.descUnresolved:
			t.DescriptionResolved = false
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: "description",
			})
		case spec != nil && spec.descDefault != nil:
			s := *spec.descDefault
			t.DeclaredDescription = &s
			t.DescriptionResolved = true
		}
	}

	useTitle := isListing || spec == nil || spec.hasTitle || spec.hasConfig || spec.wholeObject
	if spec != nil && spec.staticTitle != nil {
		s := *spec.staticTitle
		t.DeclaredTitle = &s
	} else if useTitle && !excluded("title") {
		switch {
		case desc.title != nil:
			t.DeclaredTitle = desc.title
		case desc.titleExpr != nil:
			t.TitleOpaque = true
			m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: "title", expr: desc.titleExpr})
		case desc.titleOpaque:
			t.TitleOpaque = true
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: "title",
			})
		case spec != nil && spec.titleDefault != nil:
			s := *spec.titleDefault
			t.DeclaredTitle = &s
		}
	}

	useAnn := isListing || spec == nil || spec.hasAnn || spec.hasConfig || spec.wholeObject
	if spec != nil && spec.staticAnn != nil {
		if spec.staticAnn.ref.file != "" {
			m.pendingAnnotations = append(m.pendingAnnotations, pendingAnnotation{toolIdx: toolIdx, ref: spec.staticAnn.ref})
		} else {
			t.Annotations = spec.staticAnn.annotations
			t.AnnotationTitleOpaque = spec.staticAnn.titleOpaque
			if spec.staticAnn.titleExpr != nil {
				t.AnnotationTitleOpaque = true
				m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: "annotation:title", expr: spec.staticAnn.titleExpr})
			}
			for _, field := range spec.staticAnn.unresolved {
				m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
					ToolID: t.ToolID, Field: field,
				})
			}
		}
	} else if useAnn && !excluded("annotations") && desc.hasAnnotations && desc.annotations != nil {
		t.Annotations = desc.annotations.annotations
		t.AnnotationTitleOpaque = desc.annotations.titleOpaque
		if desc.annotations.titleExpr != nil {
			t.AnnotationTitleOpaque = true
			m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: "annotation:title", expr: desc.annotations.titleExpr})
		}
		for _, field := range desc.annotations.unresolved {
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: field,
			})
		}
	}

	schemaRequired := isListing
	useSchema := isListing || spec == nil || spec.hasSchema || spec.hasConfig || spec.wholeObject
	if spec != nil && spec.staticSchema != nil {
		if m.pendingSchemas == nil {
			m.pendingSchemas = make(map[int]pendingSchema)
		}
		m.pendingSchemas[toolIdx] = pendingSchema{expr: spec.staticSchema, mode: pendingDirect}
	} else if useSchema && !excluded("inputSchema") && (schemaRequired || !desc.configComplete || desc.hasSchemaField) {
		if desc.schemaExpr != nil {
			if m.pendingSchemas == nil {
				m.pendingSchemas = make(map[int]pendingSchema)
			}
			m.pendingSchemas[toolIdx] = pendingSchema{expr: desc.schemaExpr, mode: pendingDirect}
		} else {
			t.ParametersIncomplete = true
			m.remaining -= 64 + len(site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: site.Path, Line: site.StartLine, Reason: "unresolved_input_schema",
			})
		}
	}
	if len(desc.rawOutputSchema) > 0 && !excluded("outputSchema") {
		t.RawOutputSchema = slices.Clone(desc.rawOutputSchema)
	}

	if isListing {
		if desc.name != nil || desc.nameExpr != nil {
			if m.listings == nil {
				m.listings = make(map[int]dispatchKey)
			}
			m.listings[toolIdx] = dispatchKey{instance: instance, name: t.Name}
		}
	} else {
		if m.targets == nil {
			m.targets = make(map[int]handlerRef)
		}
		if desc.hasHandler {
			m.targets[toolIdx] = desc.handlerRef
		} else {
			m.targets[toolIdx] = handlerRef{}
		}
	}

	m.result.Tools = append(m.result.Tools, t)
	m.materializedTools = true
}

func handlerRefEmpty(ref handlerRef) bool {
	return ref.body == nil && ref.imported.file == "" && ref.handlerObj == nil && !ref.returnedHandler
}

func (m *moduleSummary) resolveLoopContext(index moduleIndex, spec *loopRegSpec) (map[string]*loopBinding, map[string]map[string]evalHandlerEntry, map[string]schemaTableExport, bool) {
	bindings := make(map[string]*loopBinding, len(spec.bindings))
	handlers := make(map[string]map[string]evalHandlerEntry)
	schemas := make(map[string]schemaTableExport)
	for i := range spec.bindings {
		b := &spec.bindings[i]
		bindings[b.name] = b
		switch b.use {
		case loopBindingHandler:
			if b.handlerMap == nil {
				return nil, nil, nil, false
			}
			tbl, ok := m.evalHandlerMap(index, b.handlerMap, nil, 0)
			if !ok || len(tbl) == 0 || m.remaining < 0 {
				return nil, nil, nil, false
			}
			handlers[b.name] = tbl
		case loopBindingSchema:
			if b.schemaRef.file != "" {
				tbl, ok := m.resolveSchemaTableExport(index, b.schemaRef, nil, 0)
				if !ok || len(tbl) == 0 || m.remaining < 0 {
					return nil, nil, nil, false
				}
				schemas[b.name] = tbl
			} else {
				if len(b.schemaTable) == 0 {
					return nil, nil, nil, false
				}
				schemas[b.name] = b.schemaTable
			}
		case loopBindingMetadata, loopBindingUnused:
		}
	}
	return bindings, handlers, schemas, true
}

func (m *moduleSummary) loopItemField(index moduleIndex, desc *toolDescSummary, field string) (string, bool) {
	if desc == nil {
		return "", false
	}
	if field == "" {
		field = "name"
	}
	switch field {
	case "name":
		if desc.name != nil && *desc.name != "" {
			return *desc.name, true
		}
		if desc.nameExpr != nil {
			if s := m.evalConstString(index, desc.nameExpr); s != nil && *s != "" {
				return *s, true
			}
		}
	case "title":
		if desc.title != nil && *desc.title != "" {
			return *desc.title, true
		}
		if desc.titleExpr != nil {
			if s := m.evalConstString(index, desc.titleExpr); s != nil && *s != "" {
				return *s, true
			}
		}
	case "description":
		if desc.desc != nil && *desc.desc != "" {
			return *desc.desc, true
		}
		if desc.descExpr != nil {
			if s := m.evalConstString(index, desc.descExpr); s != nil && *s != "" {
				return *s, true
			}
		}
	}
	return "", false
}

func cloneLoopWrapperBody(wrapper, inner *handlerBody, innerPos int) *handlerBody {
	if wrapper == nil || inner == nil {
		return nil
	}
	if innerPos < 1 {
		innerPos = 1
	}
	combined := *wrapper
	combined.graph = wrapper.graph
	combined.graph.Params = slices.Clone(wrapper.graph.Params)
	combined.graph.Sinks = slices.Clone(wrapper.graph.Sinks)
	combined.graph.Edges = slices.Clone(wrapper.graph.Edges)
	combined.calls = slices.Clone(wrapper.calls)
	combined.interfile = slices.Clone(wrapper.interfile)
	for _, hit := range inner.interfile {
		if !hit.slot.Request && hit.slot.Position == innerPos {
			copied := hit
			copied.slot.Position = 1
			combined.interfile = append(combined.interfile, copied)
		}
	}
	combined.branches = maps.Clone(wrapper.branches)
	combined.branchReqPos = maps.Clone(wrapper.branchReqPos)
	combined.pendingBranches = slices.Clone(wrapper.pendingBranches)
	combined.paramDispatches = slices.Clone(wrapper.paramDispatches)
	combined.tableDispatches = slices.Clone(wrapper.tableDispatches)
	combined.delegates = slices.Clone(wrapper.delegates)
	combined.astParams = slices.Clone(wrapper.astParams)
	combined.astAccesses = maps.Clone(wrapper.astAccesses)
	combined.reqAstAccesses = slices.Clone(wrapper.reqAstAccesses)
	combined.paramAstAccesses = slices.Clone(wrapper.paramAstAccesses)
	span := model.Location{}
	if wrapper.location != nil {
		span = *wrapper.location
	}
	combined.graph.Edges = append(combined.graph.Edges, facts.CallEdge{
		Local: &inner.graph,
		Span:  span,
		Args:  []facts.Forward{{From: facts.Slot{Position: 1}, To: facts.Slot{Position: innerPos}}},
	})
	return &combined
}

func (m *moduleSummary) resolvePendingListingsAndLoops(index moduleIndex) {
	for _, pl := range m.pendingListings {
		if m.remaining < 0 {
			return
		}
		var items []evaluatedToolItem
		var failed []model.Location
		ok, overCap := m.evalToolList(index, pl.expr, nil, 0, &items, &failed, true)
		if m.remaining < 0 {
			return
		}
		if overCap || len(items) > maxStaticListItems {
			m.remaining -= 64 + len(pl.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: pl.site.Path, Line: pl.site.StartLine, Reason: "unresolved_listing",
			})
			continue
		}
		if !ok && len(failed) == 0 {
			m.remaining -= 64 + len(pl.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: pl.site.Path, Line: pl.site.StartLine, Reason: "unresolved_listing",
			})
			if len(items) == 0 {
				continue
			}
		}
		for _, fl := range failed {
			m.remaining -= 64 + len(fl.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: fl.Path, Line: fl.StartLine, Reason: "unresolved_listing",
			})
		}
		for _, item := range items {
			site := item.site
			if site.Path == "" {
				site = pl.site
			}
			beforeLen := len(m.result.Tools)
			m.materializeToolFromDesc(item.desc, site, pl.instance, true, nil)
			if pl.manualJSONRPC && len(m.result.Tools) > beforeLen {
				if m.manualProxyGapSite == nil {
					m.manualProxyGapSite = make(map[int]model.Location)
				}
				m.manualProxyGapSite[beforeLen] = pl.site
			}
		}
	}

	for _, loop := range m.pendingLoops {
		if m.remaining < 0 {
			return
		}
		if loop.spec.invalid {
			m.remaining -= 64 + len(loop.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loop.site.Path, Line: loop.site.StartLine, Reason: "loop_registration",
			})
			continue
		}
		var items []evaluatedToolItem
		ok, overCap := m.evalToolList(index, loop.listExpr, nil, 0, &items, nil, true)
		if m.remaining < 0 {
			return
		}
		if !ok || overCap || len(items) > maxStaticListItems {
			m.remaining -= 64 + len(loop.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loop.site.Path, Line: loop.site.StartLine, Reason: "loop_registration",
			})
			continue
		}
		spec := loop.spec
		if spec.handlerPlan.wrapKind == loopWrapDirect && spec.handlerPlan.innerBinding == "" && !spec.handlerPlan.innerField {
			spec.handlerPlan.innerField = true
			spec.handlerPlan.innerPos = 1
		}
		bindingMap, handlerTables, schemaTables, bindingsOK := m.resolveLoopContext(index, &spec)
		if !bindingsOK || m.remaining < 0 {
			if m.remaining < 0 {
				return
			}
			m.remaining -= 64 + len(loop.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loop.site.Path, Line: loop.site.StartLine, Reason: "loop_registration",
			})
			continue
		}
		prepared := make([]toolDescSummary, 0, len(items))
		positions := make([]int, 0, len(items))
		failed := false
		for _, item := range items {
			if item.desc == nil {
				failed = true
				break
			}
			desc := *item.desc
			if desc.annotations != nil {
				ann := *desc.annotations
				desc.annotations = &ann
			}
			if spec.schemaBinding != "" {
				b := bindingMap[spec.schemaBinding]
				if b == nil {
					failed = true
					break
				}
				key, keyOK := m.loopItemField(index, &desc, b.keyField)
				if !keyOK {
					failed = true
					break
				}
				se := schemaTables[spec.schemaBinding][key]
				if se == nil {
					failed = true
					break
				}
				desc.schemaExpr = se
				desc.hasSchemaField = true
			}
			if len(spec.staticOutputSchema) > 0 {
				desc.rawOutputSchema = slices.Clone(spec.staticOutputSchema)
			}
			plan := spec.handlerPlan
			innerRef := desc.handlerRef
			if plan.innerBinding != "" {
				b := bindingMap[plan.innerBinding]
				if b == nil {
					failed = true
					break
				}
				key, keyOK := m.loopItemField(index, &desc, b.keyField)
				if !keyOK {
					failed = true
					break
				}
				entry, exists := handlerTables[plan.innerBinding][key]
				if !exists || entry.ambiguous || handlerRefEmpty(entry.ref) {
					failed = true
					break
				}
				innerRef = entry.ref
				desc.hasHandler = true
			} else if !plan.innerField {
				failed = true
				break
			}
			if plan.innerBinding != "" || plan.innerField {
				desc.handlerRef = innerRef
				desc.hasHandler = !handlerRefEmpty(innerRef)
			}
			pos := plan.innerPos
			if pos < 1 {
				pos = 1
			}
			entryPos := pos
			if plan.wrapperBody != nil {
				entryPos = 1
				innerBody, resolved := m.resolve(index, innerRef, nil)
				if m.remaining < 0 {
					return
				}
				if !resolved || innerBody == nil {
					failed = true
					break
				}
				combined := cloneLoopWrapperBody(plan.wrapperBody, innerBody, pos)
				if combined == nil {
					failed = true
					break
				}
				desc.handlerRef = handlerRef{body: combined}
				desc.hasHandler = true
			}
			if spec.annotationsTitleFromTitle && desc.title != nil {
				if desc.annotations == nil {
					desc.annotations = &annotationSummary{}
				}
				if desc.annotations.annotations.Title == nil {
					desc.annotations.annotations.Title = desc.title
				}
				desc.hasAnnotations = true
			}
			prepared = append(prepared, desc)
			positions = append(positions, entryPos)
		}
		if failed {
			m.remaining -= 64 + len(loop.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: loop.site.Path, Line: loop.site.StartLine, Reason: "loop_registration",
			})
			continue
		}
		for i := range prepared {
			desc := prepared[i]
			toolIdx := len(m.result.Tools)
			m.materializeToolFromDesc(&desc, loop.site, serverInstanceKey{}, false, &spec)
			if positions[i] > 1 && len(m.result.Tools) > toolIdx {
				if m.targetPositions == nil {
					m.targetPositions = make(map[int]int)
				}
				m.targetPositions[toolIdx] = positions[i]
			}
		}
	}

	for _, decl := range m.pendingDeclarative {
		if m.remaining < 0 {
			return
		}
		var items []evaluatedToolItem
		ok, overCap := m.evalToolList(index, decl.expr, nil, 0, &items, nil, false)
		if m.remaining < 0 {
			return
		}
		if !ok || overCap || len(items) > maxStaticListItems {
			m.remaining -= 64 + len(decl.site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: decl.site.Path, Line: decl.site.StartLine, Reason: "unresolved_registration",
			})
			continue
		}
		for _, item := range items {
			site := item.site
			if site.Path == "" {
				site = decl.site
			}
			m.materializeToolFromDesc(item.desc, site, serverInstanceKey{}, false, nil)
		}
	}
}

// --- Static Handler Lookup Tables ---

func (f *sourceFile) buildHandlerMapExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *handlerMapExpr {
	if depth > maxConstDepth || f.remaining < 0 || n == nil {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" {
		if f.isMutatedImport(ref) {
			return nil
		}
		f.remaining -= 32 + len(ref.name)
		return &handlerMapExpr{kind: handlerMapImport, ref: ref}
	}
	if resolved == nil || f.mutated[resolved.Id()] {
		return nil
	}
	if kind(resolved) == "member_expression" {
		if iref := f.importRefs[resolved.Id()]; iref.file != "" && !f.isMutatedImport(iref) {
			f.remaining -= 32 + len(iref.name)
			return &handlerMapExpr{kind: handlerMapImport, ref: iref}
		}
		return nil
	}
	if kind(resolved) == "new_expression" {
		ctor := unwrapExpr(resolved.ChildByFieldName("constructor"))
		if kind(ctor) != "identifier" || f.text(ctor) != "Map" {
			return nil
		}
		arg := onlyArgument(resolved.ChildByFieldName("arguments"))
		arr, arrTrail := f.resolveConst(arg, nextTrail)
		if kind(arr) != "array" || f.mutated[arr.Id()] {
			return nil
		}
		var entries []handlerMapEntry
		for pair := range children(arr) {
			if f.remaining < 0 {
				return nil
			}
			if len(entries) >= maxStaticListItems {
				return nil
			}
			pnode, pTrail := f.resolveConst(pair, arrTrail)
			if kind(pnode) != "array" || f.mutated[pnode.Id()] {
				entries = append(entries, handlerMapEntry{opaque: true})
				continue
			}
			kNode := nth(pnode, 0)
			vNode := nth(pnode, 1)
			if kNode == nil || vNode == nil || nth(pnode, 2) != nil {
				entries = append(entries, handlerMapEntry{opaque: true})
				continue
			}
			entry := f.buildHandlerMapKV(kNode, vNode, pTrail, depth+1)
			entries = append(entries, entry)
		}
		if len(entries) == 0 {
			return nil
		}
		f.remaining -= 32 + len(entries)*24
		return &handlerMapExpr{kind: handlerMapLiteral, entries: entries}
	}
	unwrapped := f.unwrapConstObj(resolved)
	if kind(unwrapped) != "object" || f.mutated[unwrapped.Id()] {
		return nil
	}
	var entries []handlerMapEntry
	hasAnyHandler := false
	for item := range children(unwrapped) {
		if f.remaining < 0 {
			return nil
		}
		if len(entries) >= maxStaticListItems {
			return nil
		}
		if item.Kind() == "spread_element" {
			sub := f.buildHandlerMapExpr(first(item), nextTrail, depth+1, false)
			if sub == nil {
				entries = append(entries, handlerMapEntry{opaque: true})
			} else {
				entries = append(entries, handlerMapEntry{spread: sub})
				hasAnyHandler = true
			}
			continue
		}
		var keyNode, valNode *sitter.Node
		switch item.Kind() {
		case "pair":
			keyNode, valNode = item.ChildByFieldName("key"), item.ChildByFieldName("value")
		case "shorthand_property_identifier":
			keyNode, valNode = item, item
		case "method_definition":
			if hasToken(item, "get") || hasToken(item, "set") {
				continue
			}
			keyNode, valNode = item.ChildByFieldName("name"), item
		default:
			entries = append(entries, handlerMapEntry{opaque: true})
			continue
		}
		entry := f.buildHandlerMapProperty(keyNode, valNode, nextTrail, depth+1)
		if entry.hasHandler {
			hasAnyHandler = true
		}
		entries = append(entries, entry)
	}
	if len(entries) == 0 || (forExport && !hasAnyHandler) {
		return nil
	}
	f.remaining -= 32 + len(entries)*24
	return &handlerMapExpr{kind: handlerMapLiteral, entries: entries}
}

func (f *sourceFile) handlerMapValueRef(valNode *sitter.Node, trail constTrail, depth int) (handlerRef, bool) {
	if hr, ok := f.nodeHandlerRef(valNode); ok {
		return hr, true
	}
	if valNode == nil {
		return handlerRef{}, false
	}
	objNode := unwrapExpr(f.unwrapConstObj(f.constantValue(valNode)))
	if kind(objNode) != "object" || f.mutated[objNode.Id()] {
		return handlerRef{}, false
	}
	obj := f.object(objNode)
	return f.descriptorHandlerRef(obj, trail, depth)
}

func (f *sourceFile) buildHandlerMapProperty(keyNode, valNode *sitter.Node, trail constTrail, depth int) handlerMapEntry {
	var entry handlerMapEntry
	switch kind(keyNode) {
	case "property_identifier", "shorthand_property_identifier":
		entry.key = f.text(keyNode)
	case "string":
		if s := f.literal(keyNode); s != nil {
			entry.key = *s
		} else {
			entry.opaque = true
			return entry
		}
	case "computed_property_name":
		key, ce, ok := f.computedPropertyKey(keyNode, trail, depth)
		if !ok {
			entry.opaque = true
			return entry
		}
		entry.key = key
		entry.keyExpr = ce
	default:
		entry.opaque = true
		return entry
	}
	if hr, ok := f.handlerMapValueRef(valNode, trail, depth); ok {
		entry.handler = hr
		entry.hasHandler = true
	}
	return entry
}

func (f *sourceFile) buildHandlerMapKV(keyNode, valNode *sitter.Node, trail constTrail, depth int) handlerMapEntry {
	var entry handlerMapEntry
	if s := f.constString(keyNode); s != nil {
		entry.key = *s
	} else if ce := f.buildConstExpr(keyNode, trail, depth+1, false); ce != nil {
		entry.keyExpr = ce
	} else {
		entry.opaque = true
		return entry
	}
	if hr, ok := f.handlerMapValueRef(valNode, trail, depth); ok {
		entry.handler = hr
		entry.hasHandler = true
	}
	return entry
}

func (f *sourceFile) materializeHandlerMapExports() {
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node != nil && f.mutated[cand.node.Id()] {
			continue
		}
		var expr *handlerMapExpr
		if cand.node != nil {
			expr = f.buildHandlerMapExpr(cand.node, constTrail{}, 0, true)
		} else if cand.imported.file != "" && !f.isMutatedImport(cand.imported) {
			expr = &handlerMapExpr{kind: handlerMapImport, ref: cand.imported}
		}
		if expr == nil {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.handlerMapExports == nil {
			f.handlerMapExports = make(map[string]*handlerMapExpr)
		}
		f.handlerMapExports[name] = expr
	}
}

func (f *sourceFile) buildSchemaTableEntryExpr(val *sitter.Node, trail constTrail, depth int) *schemaExpr {
	if val == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(val, trail)
	if ref.file == "" && resolved != nil && !f.mutated[resolved.Id()] {
		unwrapped, _ := f.unwrapToolValue(resolved, false, false)
		unwrapped = unwrapExpr(unwrapped)
		if kind(unwrapped) == "object" && !f.mutated[unwrapped.Id()] {
			obj := f.object(unwrapped)
			if inputShape := obj.values["inputShape"]; inputShape != nil {
				return f.buildSchemaExpr(inputShape, nextTrail, depth+1, false)
			}
		}
	}
	return f.buildSchemaExpr(val, trail, depth+1, false)
}

func (f *sourceFile) buildSchemaTableExportFromNode(n *sitter.Node, trail constTrail, depth int) schemaTableExport {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" || resolved == nil || f.mutated[resolved.Id()] {
		return nil
	}
	unwrapped, _ := f.unwrapToolValue(resolved, false, false)
	unwrapped = unwrapExpr(unwrapped)
	if kind(unwrapped) != "object" || f.mutated[unwrapped.Id()] {
		return nil
	}
	entries, ok := f.objectWithComputedKeys(unwrapped, nextTrail, depth+1)
	if !ok || len(entries) == 0 || len(entries) > maxStaticListItems {
		return nil
	}
	out := make(schemaTableExport, len(entries))
	for _, entry := range entries {
		if f.remaining < 0 {
			return nil
		}
		if entry.key == "" || entry.keyExpr != nil {
			return nil
		}
		se := f.buildSchemaTableEntryExpr(entry.value, nextTrail, depth+1)
		if se == nil {
			return nil
		}
		out[entry.key] = se
		f.remaining -= 16 + len(entry.key)
	}
	if f.remaining < 0 || len(out) == 0 {
		return nil
	}
	return out
}

func (f *sourceFile) materializeSchemaTableExports() {
	if f.remaining < 0 {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node == nil || cand.imported.file != "" || f.mutated[cand.node.Id()] {
			continue
		}
		tbl := f.buildSchemaTableExportFromNode(cand.node, constTrail{}, 0)
		if len(tbl) == 0 {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		if f.schemaTableExports == nil {
			f.schemaTableExports = make(map[string]schemaTableExport)
		}
		f.schemaTableExports[name] = tbl
	}
}

func (m *moduleSummary) resolveSchemaTableExport(index moduleIndex, ref importRef, stack []importRef, depth int) (schemaTableExport, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > maxRouterDepth || ref.file == "" || ref.name == "" || ref.name == "*" {
		return nil, false
	}
	for _, seen := range stack {
		if seen == ref {
			return nil, false
		}
	}
	next := append(append([]importRef(nil), stack...), ref)
	mod := index[ref.file]
	if mod == nil {
		return nil, false
	}
	if tbl, ok := mod.schemaTableExports[ref.name]; ok && len(tbl) > 0 {
		return tbl, true
	}
	if target, ok := mod.exports[ref.name]; ok {
		if target.imported.file != "" && !mod.objMutatedImports[target.imported] && !mod.objMutatedImports[importRef{file: target.imported.file, name: "*"}] {
			return m.resolveSchemaTableExport(index, target.imported, next, depth+1)
		}
		return nil, false
	}
	if ref.name == "default" {
		return nil, false
	}
	var found schemaTableExport
	count := 0
	for _, star := range mod.stars {
		tbl, ok := m.resolveSchemaTableExport(index, importRef{file: star, name: ref.name}, next, depth+1)
		if m.remaining < 0 {
			return nil, false
		}
		if !ok || len(tbl) == 0 {
			continue
		}
		count++
		if count > 1 {
			return nil, false
		}
		found = tbl
	}
	if count == 1 {
		return found, true
	}
	return nil, false
}

type evalHandlerEntry struct {
	ref       handlerRef
	ambiguous bool
}

func (m *moduleSummary) evalHandlerMap(index moduleIndex, expr *handlerMapExpr, stack []importRef, depth int) (map[string]evalHandlerEntry, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 16 || expr == nil {
		return nil, false
	}
	switch expr.kind {
	case handlerMapImport:
		mod := index[expr.ref.file]
		if mod == nil || len(stack) >= maxRouterDepth+1 || slices.Contains(stack, expr.ref) {
			return nil, false
		}
		stack = append(stack, expr.ref)
		if target, ok := mod.handlerMapExports[expr.ref.name]; ok {
			return m.evalHandlerMap(index, target, stack, depth+1)
		}
		if expr.ref.name == "default" || expr.ref.name == "" {
			return nil, false
		}
		var found map[string]evalHandlerEntry
		for _, star := range mod.stars {
			res, ok := m.evalHandlerMap(index, &handlerMapExpr{kind: handlerMapImport, ref: importRef{file: star, name: expr.ref.name}}, stack, depth+1)
			if m.remaining < 0 {
				return nil, false
			}
			if ok && res != nil {
				if found != nil {
					return nil, false
				}
				found = res
			}
		}
		return found, found != nil
	case handlerMapLiteral:
		out := make(map[string]evalHandlerEntry, len(expr.entries))
		put := func(k string, e evalHandlerEntry) {
			if prev, exists := out[k]; exists {
				_ = prev
				out[k] = evalHandlerEntry{ambiguous: true}
				return
			}
			out[k] = e
		}
		for _, entry := range expr.entries {
			if m.remaining < 0 {
				return nil, false
			}
			if entry.opaque {
				// Dynamic key could collide with earlier keys; reject the table.
				return nil, false
			}
			if entry.spread != nil {
				sub, ok := m.evalHandlerMap(index, entry.spread, stack, depth+1)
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
				s := m.evalConstString(index, entry.keyExpr)
				if s == nil {
					return nil, false
				}
				key = *s
			}
			if !entry.hasHandler {
				put(key, evalHandlerEntry{ambiguous: true})
				continue
			}
			put(key, evalHandlerEntry{ref: entry.handler})
		}
		return out, true
	default:
		return nil, false
	}
}

// --- Dispatch Selector & Router Observation ---

func (f *sourceFile) dispatchSelector(n, fn *sitter.Node, env *scope) (dispatchArgKind, int) {
	if n == nil || fn == nil {
		return dispatchArgNone, 0
	}
	if pos, ok := f.nameSelectorPos(n, fn, env); ok {
		return dispatchArgReqName, pos
	}
	u := unwrapExpr(n)
	if kind(u) == "identifier" {
		b, _ := env.lookup(f.text(u))
		if b.graphOwner == fn.Id() && b.graphSlot.Field == "" && b.graphSlot.Position >= 1 {
			return dispatchArgParam, b.graphSlot.Position
		}
	}
	return dispatchArgNone, 0
}

func (f *sourceFile) dispatchArgsKind(n, fn *sitter.Node, env *scope) (dispatchArgKind, int) {
	if n == nil || fn == nil {
		return dispatchArgNone, 0
	}
	b := f.value(n, env)
	if b.reqArgsOwner == fn.Id() {
		return dispatchArgReqArgs, bindingReqPos(b)
	}
	if b.paramOwner == fn.Id() && b.public == "" {
		// Could be `request` (for CallToolRequestSchema) or formal param #1.
		return dispatchArgRequest, bindingReqPos(b)
	}
	if b.graphOwner == fn.Id() && b.graphSlot.Field == "" && b.graphSlot.Position >= 1 {
		return dispatchArgParam, b.graphSlot.Position
	}
	return dispatchArgNone, 0
}

func (f *sourceFile) observeLookupBinding(value, owner *sitter.Node, env *scope) *dispatchLookupBinding {
	if owner == nil || value == nil {
		return nil
	}
	tblNode, kKind, kPos := f.matchTableLookupNode(value, owner, env)
	if tblNode == nil {
		return nil
	}
	return &dispatchLookupBinding{owner: owner.Id(), keyKind: kKind, keyPos: kPos, tableNode: tblNode}
}

func (f *sourceFile) matchTableLookupNode(n, owner *sitter.Node, env *scope) (*sitter.Node, dispatchArgKind, int) {
	u := unwrapExpr(n)
	if u == nil {
		return nil, dispatchArgNone, 0
	}
	for depth := 0; depth < maxDepth; depth++ {
		switch u.Kind() {
		case "member_expression":
			prop := f.text(u.ChildByFieldName("property"))
			switch prop {
			case "handler", "execute", "callback", "fn", "run", "call":
				obj := unwrapExpr(u.ChildByFieldName("object"))
				if kind(obj) == "identifier" {
					if b, ok := env.lookup(f.text(obj)); ok && b.dispatchLookup != nil && b.dispatchLookup.owner == owner.Id() {
						return b.dispatchLookup.tableNode, b.dispatchLookup.keyKind, b.dispatchLookup.keyPos
					}
				}
				if obj == nil {
					return nil, dispatchArgNone, 0
				}
				u = obj
				continue
			}
			return nil, dispatchArgNone, 0
		case "subscript_expression":
			kKind, kPos := f.dispatchSelector(u.ChildByFieldName("index"), owner, env)
			if kKind == dispatchArgNone {
				return nil, dispatchArgNone, 0
			}
			return u.ChildByFieldName("object"), kKind, kPos
		case "call_expression":
			fn := unwrapExpr(u.ChildByFieldName("function"))
			if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "get" {
				return nil, dispatchArgNone, 0
			}
			arg := onlyArgument(u.ChildByFieldName("arguments"))
			kKind, kPos := f.dispatchSelector(arg, owner, env)
			if kKind == dispatchArgNone {
				return nil, dispatchArgNone, 0
			}
			return fn.ChildByFieldName("object"), kKind, kPos
		default:
			return nil, dispatchArgNone, 0
		}
	}
	return nil, dispatchArgNone, 0
}

func (f *sourceFile) isTopLevelDispatchStmt(stmt, fn *sitter.Node) bool {
	if stmt == nil || fn == nil {
		return false
	}
	parent := stmt.Parent()
	for kind(parent) == "else_clause" {
		if parent.Parent() == nil {
			return false
		}
		parent = parent.Parent().Parent()
	}
	fnBody := fn.ChildByFieldName("body")
	if fnBody == nil || parent == nil {
		return false
	}
	if parent.Id() == fnBody.Id() {
		return true
	}
	tryStmt := parent.Parent()
	return kind(parent) == "statement_block" && kind(tryStmt) == "try_statement" &&
		tryStmt.ChildByFieldName("body") != nil && tryStmt.ChildByFieldName("body").Id() == parent.Id() &&
		tryStmt.Parent() != nil && tryStmt.Parent().Id() == fnBody.Id()
}

func (f *sourceFile) isTopLevelCall(call, fn *sitter.Node, allowIfGuard bool) bool {
	if call == nil || fn == nil {
		return false
	}
	checkStmt := func(stmt *sitter.Node) bool {
		if f.isTopLevelDispatchStmt(stmt, fn) {
			return true
		}
		if !allowIfGuard {
			return false
		}
		parent := stmt.Parent()
		if kind(parent) == "statement_block" {
			parent = parent.Parent()
		}
		if kind(parent) == "if_statement" {
			cond := unwrapExpr(parent.ChildByFieldName("condition"))
			if kind(cond) == "binary_expression" && (kind(cond.ChildByFieldName("operator")) == "===" || kind(cond.ChildByFieldName("operator")) == "==") {
				return false
			}
			return f.isTopLevelDispatchStmt(parent, fn)
		}
		return false
	}
	cur := call.Parent()
	for depth := 0; depth < 8 && cur != nil; depth++ {
		switch cur.Kind() {
		case "await_expression", "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
			cur = cur.Parent()
		case "variable_declarator":
			cur = cur.Parent()
			if kind(cur) == "lexical_declaration" || kind(cur) == "variable_declaration" {
				return checkStmt(cur)
			}
			return false
		case "assignment_expression":
			cur = cur.Parent()
		case "return_statement", "expression_statement":
			return checkStmt(cur)
		default:
			// Arrow function with direct expression body `async (req) => dispatch(req)`.
			if cur.Id() == fn.Id() && fn.Kind() == "arrow_function" {
				return true
			}
			return false
		}
	}
	return false
}

func (f *sourceFile) observeRouterCall(call *sitter.Node, env *scope, owner *sitter.Node) {
	f.observeRouterCallAt(call, env, owner, owner, 0)
}

func (f *sourceFile) observeRouterCallAt(call *sitter.Node, env *scope, owner, topFn *sitter.Node, thunkDepth int) {
	if owner == nil || topFn == nil || call == nil || f.remaining < 0 {
		return
	}
	isTop := f.isTopLevelCall(call, topFn, false)
	isGuard := isTop || f.isTopLevelCall(call, topFn, true)
	if !isGuard {
		return
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	// Check for static handler lookup table dispatch: handlers[name](args) or handler(args).
	tblNode, kKind, kPos := f.matchTableLookupNode(fn, owner, env)
	if tblNode == nil && kind(fn) == "identifier" {
		if b, ok := env.lookup(f.text(fn)); ok && b.dispatchLookup != nil && b.dispatchLookup.owner == owner.Id() {
			tblNode = b.dispatchLookup.tableNode
			kKind = b.dispatchLookup.keyKind
			kPos = b.dispatchLookup.keyPos
		}
	}
	if tblNode != nil {
		td := tableDispatch{
			keyKind:  kKind,
			keyPos:   kPos,
			callSpan: *f.location(call),
		}
		pos := 0
		for arg := range children(args) {
			if kind(arg) == "spread_element" {
				return
			}
			pos++
			ak, ap := f.dispatchArgsKind(arg, owner, env)
			switch ak {
			case dispatchArgReqArgs:
				if td.hasReqArgs {
					td.reqArgsAmbig = true
				} else {
					td.hasReqArgs = true
					td.reqArgsFromPos = max(1, ap)
					td.toReqArgs = pos
				}
			case dispatchArgRequest, dispatchArgParam:
				if ap < 1 {
					continue
				}
				if kKind == dispatchArgReqName && (kPos <= 0 || ap == kPos) {
					if td.hasReqFwd && (td.toReqPos != pos || td.reqFwdFromPos != ap) {
						td.reqArgsAmbig = true
					} else {
						td.hasReqFwd = true
						td.reqFwdFromPos = ap
						td.toReqPos = pos
					}
				} else if ap != kPos {
					td.paramFwds = append(td.paramFwds, paramForward{from: ap, to: pos})
				}
			}
		}
		b := f.body(owner)
		f.remaining -= 32 + len(td.paramFwds)*16
		f.routerActions = append(f.routerActions, func() {
			tbl := f.buildHandlerMapExpr(tblNode, constTrail{}, 0, false)
			if tbl == nil {
				return
			}
			td.tableExpr = tbl
			f.remaining -= 48
			b.tableDispatches = append(b.tableDispatches, td)
		})
		return
	}

	// Descend into inline thunk arguments of higher-order wrappers such as
	// runWithCallAttribution(..., () => dispatchToolRequest(req)) even when the
	// wrapper itself is imported or otherwise opaque.
	if isTop && thunkDepth < maxRouterDepth {
		f.observeThunkArguments(args, env, owner, thunkDepth+1)
	}

	// Check for delegated router call: handleToolCall(request) or dispatchTool(name, args).
	hr, ok := f.nodeHandlerRef(fn)
	if !ok {
		target := f.reference(fn, env)
		switch {
		case target.handler != nil:
			hr, ok = handlerRef{body: f.body(target.handler)}, true
		case isFunction(target.constant) && owner.EndByte() <= target.constant.StartByte():
			hr, ok = handlerRef{body: f.body(target.constant)}, true
		case target.ref.file != "":
			hr, ok = handlerRef{imported: target.ref}, true
		}
	}
	if !ok {
		return
	}
	del := routerDelegate{
		callee:   hr,
		callSpan: *f.location(call),
	}
	pos := 0
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			return
		}
		pos++
		if b := f.value(arg, env); b.reqParamsOwner == owner.Id() {
			del.paramFwds = append(del.paramFwds, paramForward{from: bindingReqPos(b), to: pos})
			continue
		}
		kk, kp := f.dispatchSelector(arg, owner, env)
		if kk == dispatchArgReqName {
			del.hasReqName = true
			del.reqNameFromPos = max(1, kp)
			del.toReqName = pos
			continue
		}
		ak, ap := f.dispatchArgsKind(arg, owner, env)
		switch ak {
		case dispatchArgReqArgs:
			del.hasReqArgs = true
			del.reqArgsFromPos = max(1, ap)
			del.toReqArgs = pos
		case dispatchArgRequest:
			if !del.hasReqFwd {
				del.hasReqFwd = true
				del.toReqPos = pos
			}
			from := kp
			if from < 1 {
				from = ap
			}
			if from >= 1 {
				del.paramFwds = append(del.paramFwds, paramForward{from: from, to: pos})
			}
		case dispatchArgParam:
			del.paramFwds = append(del.paramFwds, paramForward{from: ap, to: pos})
		}
	}
	if !del.hasReqFwd && !del.hasReqName && len(del.paramFwds) == 0 {
		return
	}
	b := f.body(owner)
	f.remaining -= 48 + len(del.paramFwds)*16
	b.delegates = append(b.delegates, del)
}

func thunkParameters(fn *sitter.Node) []*sitter.Node {
	if param := fn.ChildByFieldName("parameter"); param != nil {
		return []*sitter.Node{param}
	}
	var params []*sitter.Node
	for param := range children(fn.ChildByFieldName("parameters")) {
		params = append(params, param)
	}
	return params
}

func (f *sourceFile) observeThunkArguments(args *sitter.Node, env *scope, owner *sitter.Node, depth int) {
	if args == nil || env == nil || owner == nil || depth > maxRouterDepth || f.remaining < 0 {
		return
	}
	var candidates []binding
	seenPos := make(map[int]bool)
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			continue
		}
		t := unwrapExpr(arg)
		if kind(t) == "arrow_function" || kind(t) == "function_expression" {
			continue
		}
		b := f.value(arg, env)
		if b.graphOwner == owner.Id() && b.graphSlot.Field == "" && b.graphSlot.Position >= 1 && !seenPos[b.graphSlot.Position] {
			seenPos[b.graphSlot.Position] = true
			candidates = append(candidates, b)
		}
	}
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			continue
		}
		t := unwrapExpr(arg)
		if kind(t) != "arrow_function" && kind(t) != "function_expression" {
			continue
		}
		if len(thunkParameters(t)) == 1 && len(candidates) > 0 && len(candidates) <= 8 {
			for _, alias := range candidates {
				f.observeThunkFunction(t, env, owner, alias, true, depth)
			}
			continue
		}
		f.observeThunkFunction(t, env, owner, binding{}, false, depth)
	}
}

func (f *sourceFile) observeThunkFunction(thunk *sitter.Node, env *scope, owner *sitter.Node, alias binding, aliasOK bool, depth int) {
	body := thunk.ChildByFieldName("body")
	if body == nil || f.remaining < 0 {
		return
	}
	thunkEnv := &scope{parent: env, names: make(map[string]binding), function: true}
	params := thunkParameters(thunk)
	for i, param := range params {
		b := binding{}
		if i == 0 && len(params) == 1 && aliasOK {
			b = alias
		}
		f.bindPattern(thunkEnv, param, b, 0)
	}
	var scan func(*sitter.Node, *scope, int)
	scan = func(n *sitter.Node, curEnv *scope, d int) {
		if n == nil || d > maxDepth || f.remaining < 0 || isFunction(n) {
			return
		}
		f.remaining--
		switch n.Kind() {
		case "statement_block":
			blockEnv := &scope{parent: curEnv, names: make(map[string]binding)}
			for stmt := range children(n) {
				if stmt.Kind() == "export_statement" {
					stmt = stmt.ChildByFieldName("declaration")
				}
				switch kind(stmt) {
				case "function_declaration", "class_declaration", "enum_declaration":
					if name := stmt.ChildByFieldName("name"); name != nil {
						blockEnv.names[f.text(name)] = binding{}
					}
				case "lexical_declaration", "variable_declaration":
					for decl := range children(stmt) {
						f.bindPattern(blockEnv, decl.ChildByFieldName("name"), binding{}, 0)
					}
				}
			}
			curEnv = blockEnv
		case "for_statement", "for_in_statement":
			loopEnv := &scope{parent: curEnv, names: make(map[string]binding)}
			f.bindPattern(loopEnv, n.ChildByFieldName("left"), binding{}, 0)
			curEnv = loopEnv
		case "catch_clause":
			catchEnv := &scope{parent: curEnv, names: make(map[string]binding)}
			f.bindPattern(catchEnv, n.ChildByFieldName("parameter"), binding{}, 0)
			curEnv = catchEnv
		case "variable_declarator":
			name, value := n.ChildByFieldName("name"), n.ChildByFieldName("value")
			b := f.value(value, curEnv)
			b.dispatchLookup = f.observeLookupBinding(value, owner, curEnv)
			b.mutable = n.Parent() == nil || kind(n.Parent().ChildByFieldName("kind")) != "const"
			if !b.mutable && kind(name) == "identifier" {
				b.constant = value
			}
			f.bindPattern(curEnv, name, b, 0)
		case "assignment_expression", "augmented_assignment_expression":
			left := unwrapExpr(n.ChildByFieldName("left"))
			if kind(left) == "identifier" {
				varName := f.text(left)
				var val binding
				if n.Kind() == "assignment_expression" {
					val = f.value(n.ChildByFieldName("right"), curEnv)
					val.dispatchLookup = f.observeLookupBinding(n.ChildByFieldName("right"), owner, curEnv)
					val.constant = nil
				}
				val.mutable = true
				for s := curEnv; s != nil; s = s.parent {
					if _, declared := s.names[varName]; declared || s.function {
						s.names[varName] = val
						break
					}
				}
			}
		case "call_expression":
			f.observeRouterCallAt(n, curEnv, owner, thunk, depth)
			for arg := range children(n.ChildByFieldName("arguments")) {
				t := unwrapExpr(arg)
				if kind(arg) == "spread_element" || kind(t) == "arrow_function" || kind(t) == "function_expression" {
					continue
				}
				scan(arg, curEnv, d+1)
			}
			return
		}
		for child := range children(n) {
			scan(child, curEnv, d+1)
		}
	}
	scan(body, thunkEnv, 0)
}

func (f *sourceFile) recordParamBranch(fn *sitter.Node, paramPos int, value *sitter.Node, branch *model.Location) {
	if fn == nil || branch == nil || paramPos < 1 {
		return
	}
	b := f.body(fn)
	var pb *paramBranches
	for i := range b.paramDispatches {
		if b.paramDispatches[i].paramPos == paramPos {
			pb = &b.paramDispatches[i]
			break
		}
	}
	if pb == nil {
		b.paramDispatches = append(b.paramDispatches, paramBranches{paramPos: paramPos})
		pb = &b.paramDispatches[len(b.paramDispatches)-1]
	}
	name := f.constString(value)
	if name == nil {
		if value != nil {
			if expr := f.buildConstExpr(value, constTrail{}, 0, false); expr != nil {
				f.remaining -= 48
				pb.pending = append(pb.pending, pendingBranch{key: callSchema, expr: expr, branch: branch})
			}
		}
		return
	}
	f.remaining -= 64 + len(*name)
	if pb.branches == nil {
		pb.branches = make(map[string]*model.Location)
	}
	if _, dup := pb.branches[*name]; dup {
		pb.branches[*name] = nil
	} else {
		pb.branches[*name] = branch
	}
}

func (m *moduleSummary) resolvePendingParamBranches(index moduleIndex) {
	for _, b := range m.bodiesList {
		if m.remaining < 0 {
			return
		}
		for i := range b.paramDispatches {
			pd := &b.paramDispatches[i]
			for _, pb := range pd.pending {
				name := m.evalConstString(index, pb.expr)
				if name == nil || pb.branch == nil {
					continue
				}
				m.remaining -= 64 + len(*name)
				if pd.branches == nil {
					pd.branches = make(map[string]*model.Location)
				}
				if _, dup := pd.branches[*name]; dup {
					pd.branches[*name] = nil
				} else {
					pd.branches[*name] = pb.branch
				}
			}
		}
	}
}

type resolvedDispatch struct {
	body   *handlerBody
	branch *model.Location
	// hasArgs reports whether the caller's tool arguments flow into body via a
	// supported forwarding path at position (0 = request.params.arguments,
	// 1+ = formal param slot). When false, handler identity is still known for
	// structural sinks, but parameter-dependent sinks and handler AST fallback
	// must not attribute formal parameters to the caller.
	hasArgs  bool
	position int
}

func (m *moduleSummary) resolveDispatch(index moduleIndex, body *handlerBody, toolName string, mode delegateMode, reqPos, namePos, argsPos, depth int, seen []*handlerBody) (resolvedDispatch, bool) {
	m.remaining -= 16
	if m.remaining < 0 || body == nil || depth > maxRouterDepth || slices.Contains(seen, body) {
		return resolvedDispatch{}, false
	}
	if reqPos < 1 {
		reqPos = 1
	}
	seen = append(seen, body)

	var found *resolvedDispatch
	ambig := false
	record := func(cand resolvedDispatch) {
		if ambig {
			return
		}
		if found != nil {
			if found.body == cand.body && found.hasArgs == cand.hasArgs && found.position == cand.position &&
				((found.branch == nil && cand.branch == nil) || (found.branch != nil && cand.branch != nil && *found.branch == *cand.branch)) {
				return
			}
			ambig = true
			return
		}
		c := cand
		found = &c
	}

	// 1. Direct switch/if branches.
	switch mode {
	case delegateRequest:
		if branch := body.branches[toolName]; branch != nil {
			branchPos := body.branchReqPos[toolName]
			if branchPos == 0 {
				branchPos = 1
			}
			if branchPos == reqPos {
				record(resolvedDispatch{body: body, branch: branch, hasArgs: true, position: 0})
			}
		}
	case delegateNameArgs:
		for i := range body.paramDispatches {
			if body.paramDispatches[i].paramPos == namePos {
				if branch := body.paramDispatches[i].branches[toolName]; branch != nil {
					if argsPos > 0 {
						record(resolvedDispatch{body: body, branch: branch, hasArgs: true, position: argsPos})
					} else {
						record(resolvedDispatch{body: body, branch: branch, hasArgs: false, position: -1})
					}
				}
			}
		}
	}

	// 2. Static handler lookup tables.
	for _, td := range body.tableDispatches {
		if m.remaining < 0 {
			return resolvedDispatch{}, false
		}
		keyMatch := (mode == delegateRequest && td.keyKind == dispatchArgReqName && (td.keyPos <= 0 || td.keyPos == reqPos)) ||
			(mode == delegateNameArgs && td.keyKind == dispatchArgParam && td.keyPos == namePos)
		if !keyMatch {
			continue
		}
		hmap, ok := m.evalHandlerMap(index, td.tableExpr, nil, 0)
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
		targetBody, rok := m.resolve(index, entry.ref, nil)
		if !rok || targetBody == nil {
			continue
		}
		pos := -1
		hasArgs := false
		var branch *model.Location
		switch mode {
		case delegateRequest:
			hasReqFwd := td.hasReqFwd && (td.reqFwdFromPos == 0 || td.reqFwdFromPos == reqPos)
			hasReqArgs := td.hasReqArgs && (td.reqArgsFromPos == 0 || td.reqArgsFromPos == reqPos)
			switch {
			case td.reqArgsAmbig || (hasReqFwd && hasReqArgs):
			case hasReqFwd && td.toReqPos >= 1:
				pos = 0
				hasArgs = true
				branch = targetBody.location
			case hasReqArgs && td.toReqArgs >= 1:
				pos = td.toReqArgs
				hasArgs = true
			}
		case delegateNameArgs:
			if argsPos > 0 {
				matched := 0
				for _, pf := range td.paramFwds {
					if pf.from == argsPos && pf.to >= 1 {
						pos = pf.to
						matched++
					}
				}
				if matched == 1 {
					hasArgs = true
				} else {
					pos = -1
				}
			}
		}
		record(resolvedDispatch{body: targetBody, branch: branch, hasArgs: hasArgs, position: pos})
	}

	// 3. Delegated router functions (depth <= 4).
	if depth < maxRouterDepth {
		for _, del := range body.delegates {
			if m.remaining < 0 {
				return resolvedDispatch{}, false
			}
			var nextMode delegateMode
			var nextReqPos, nextNamePos, nextArgsPos int
			switch mode {
			case delegateRequest:
				if del.hasReqName && (del.reqNameFromPos == 0 || del.reqNameFromPos == reqPos) {
					nextMode = delegateNameArgs
					nextNamePos = del.toReqName
					if del.hasReqArgs && (del.reqArgsFromPos == 0 || del.reqArgsFromPos == reqPos) {
						nextArgsPos = del.toReqArgs
					}
				} else {
					matched := 0
					for _, pf := range del.paramFwds {
						if pf.from == reqPos && pf.to >= 1 {
							nextReqPos = pf.to
							matched++
						}
					}
					if matched != 1 {
						continue
					}
					nextMode = delegateRequest
				}
			case delegateNameArgs:
				for _, pf := range del.paramFwds {
					if pf.from == namePos && nextNamePos == 0 {
						nextNamePos = pf.to
					}
					if argsPos > 0 && pf.from == argsPos && nextArgsPos == 0 {
						nextArgsPos = pf.to
					}
				}
				if nextNamePos == 0 {
					continue
				}
				nextMode = delegateNameArgs
			default:
				continue
			}
			calleeBody, ok := m.resolve(index, del.callee, nil)
			if !ok || calleeBody == nil {
				continue
			}
			if res, rok := m.resolveDispatch(index, calleeBody, toolName, nextMode, nextReqPos, nextNamePos, nextArgsPos, depth+1, seen); rok {
				record(res)
			}
		}
	}

	if ambig || found == nil {
		return resolvedDispatch{}, false
	}
	return *found, true
}

// --- Static-Array Loop Unrolling ---

func (f *sourceFile) scanLoopBodyBindings(call *sitter.Node, ctx *staticLoopCtx, draft *loopParseDraft) bool {
	if call == nil || ctx == nil || draft == nil || f.remaining < 0 {
		return false
	}
	ctx.bindingDrafts = make(map[string]*loopBindingDraft)
	body := ctx.bodyNode
	if kind(body) != "statement_block" {
		return true
	}
	bindings := 0
	for stmt := range children(body) {
		if f.remaining < 0 {
			return false
		}
		if stmt.StartByte() <= call.StartByte() && call.StartByte() < stmt.EndByte() {
			break
		}
		if stmt.StartByte() > call.StartByte() {
			break
		}
		f.remaining -= 4
		switch stmt.Kind() {
		case "lexical_declaration":
			if kind(stmt.ChildByFieldName("kind")) != "const" {
				return false
			}
			for decl := range children(stmt) {
				if f.remaining < 0 {
					return false
				}
				if decl.Kind() != "variable_declarator" {
					return false
				}
				bindings++
				if bindings > 16 {
					return false
				}
				nameNode := decl.ChildByFieldName("name")
				value := decl.ChildByFieldName("value")
				if kind(nameNode) != "identifier" || value == nil {
					continue
				}
				tableNode, keyField, ok := f.loopIndexedLookupExpr(value, ctx)
				if !ok {
					continue
				}
				bd := &loopBindingDraft{name: f.text(nameNode), keyField: keyField, tableNode: tableNode}
				ctx.bindingDrafts[bd.name] = bd
				draft.bindings = append(draft.bindings, bd)
			}
		case "if_statement":
			if !f.isBenignLoopGuard(stmt) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (f *sourceFile) loopIndexedLookupExpr(n *sitter.Node, ctx *staticLoopCtx) (*sitter.Node, string, bool) {
	u := unwrapExpr(n)
	if u == nil || kind(u) != "subscript_expression" || u.ChildByFieldName("optional_chain") != nil {
		return nil, "", false
	}
	obj := unwrapExpr(u.ChildByFieldName("object"))
	if kind(obj) != "identifier" && kind(obj) != "member_expression" {
		return nil, "", false
	}
	keyField, ok := f.loopIndexKeyField(u.ChildByFieldName("index"), ctx)
	if !ok {
		return nil, "", false
	}
	return obj, keyField, true
}

func (f *sourceFile) loopIndexKeyField(n *sitter.Node, ctx *staticLoopCtx) (string, bool) {
	u := unwrapExpr(n)
	if u == nil || ctx == nil {
		return "", false
	}
	switch kind(u) {
	case "identifier":
		if ctx.itemVar != "" && f.text(u) == ctx.itemVar {
			return "", false
		}
		switch ctx.destructured[f.text(u)] {
		case loopFieldName:
			return "name", true
		case loopFieldTitle:
			return "title", true
		case loopFieldDescription:
			return "description", true
		default:
			return "", false
		}
	case "member_expression":
		obj := unwrapExpr(u.ChildByFieldName("object"))
		if ctx.itemVar != "" && kind(obj) == "identifier" && f.text(obj) == ctx.itemVar {
			switch f.text(u.ChildByFieldName("property")) {
			case "name":
				return "name", true
			case "title":
				return "title", true
			case "description":
				return "description", true
			}
		}
	}
	return "", false
}

func (f *sourceFile) isBenignLoopGuard(stmt *sitter.Node) bool {
	if stmt == nil || kind(stmt) != "if_statement" || stmt.ChildByFieldName("alternative") != nil {
		return false
	}
	cond := stmt.ChildByFieldName("condition")
	if cond == nil || !f.loopGuardConditionSafe(cond, 0) {
		return false
	}
	return f.loopGuardBodyExits(stmt.ChildByFieldName("consequence"))
}

func (f *sourceFile) loopGuardConditionSafe(n *sitter.Node, depth int) bool {
	if n == nil || depth > 32 || f.remaining < 0 {
		return false
	}
	f.remaining--
	switch n.Kind() {
	case "parenthesized_expression", "unary_expression", "binary_expression", "ternary_expression",
		"identifier", "member_expression", "subscript_expression", "property_identifier",
		"true", "false", "null", "undefined", "number", "string", "template_string",
		"template_substitution", "non_null_expression", "as_expression", "satisfies_expression", "optional_chain":
	case "call_expression", "new_expression", "assignment_expression", "augmented_assignment_expression",
		"update_expression", "function_declaration", "function_expression", "arrow_function",
		"class", "class_declaration", "await_expression", "yield_expression":
		return false
	default:
		return false
	}
	for child := range children(n) {
		if !f.loopGuardConditionSafe(child, depth+1) {
			return false
		}
	}
	return true
}

func (f *sourceFile) loopGuardBodyExits(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "throw_statement", "continue_statement", "return_statement", "break_statement":
		return true
	case "statement_block":
		count := 0
		for stmt := range children(n) {
			count++
			if count > 1 || !f.loopGuardBodyExits(stmt) {
				return false
			}
		}
		return count == 1
	default:
		return false
	}
}

func (f *sourceFile) loopSchemaBindingFromExpr(u *sitter.Node, ctx *staticLoopCtx) (string, bool) {
	if u == nil || ctx == nil || len(ctx.bindingDrafts) == 0 {
		return "", false
	}
	switch kind(u) {
	case "identifier":
		b := ctx.bindingDrafts[f.text(u)]
		if b == nil {
			return "", false
		}
		if b.use != loopBindingUnused && b.use != loopBindingSchema {
			return "", false
		}
		b.use = loopBindingSchema
		return b.name, true
	case "member_expression":
		obj := unwrapExpr(u.ChildByFieldName("object"))
		if kind(obj) != "identifier" {
			return "", false
		}
		b := ctx.bindingDrafts[f.text(obj)]
		if b == nil {
			return "", false
		}
		switch f.text(u.ChildByFieldName("property")) {
		case "inputShape", "inputSchema", "schema", "shape", "parameters":
		default:
			return "", false
		}
		if b.use != loopBindingUnused && b.use != loopBindingSchema {
			return "", false
		}
		b.use = loopBindingSchema
		return b.name, true
	}
	return "", false
}

func (f *sourceFile) classifyLoopSchemaExprDepth(n *sitter.Node, ctx *staticLoopCtx, depth int) (string, bool) {
	if n == nil || depth > 8 || f.remaining < 0 {
		return "", false
	}
	u := unwrapExpr(n)
	if u == nil {
		return "", false
	}
	if f.classifyLoopExpr(u, ctx) == loopFieldSchema {
		return "", true
	}
	if binding, ok := f.loopSchemaBindingFromExpr(u, ctx); ok {
		return binding, true
	}
	if kind(u) != "call_expression" {
		return "", false
	}
	if info, ok := f.zodCalls[u.Id()]; ok && info.method == "object" {
		return f.classifyLoopSchemaExprDepth(onlyArgument(u.ChildByFieldName("arguments")), ctx, depth+1)
	}
	fn := unwrapExpr(u.ChildByFieldName("function"))
	if kind(fn) == "member_expression" {
		method := f.text(fn.ChildByFieldName("property"))
		if method == "object" {
			if binding, ok := f.classifyLoopSchemaExprDepth(onlyArgument(u.ChildByFieldName("arguments")), ctx, depth+1); ok {
				return binding, true
			}
		}
		if f.isZodModifier(method) || method == "strict" || method == "passthrough" || method == "strip" {
			return f.classifyLoopSchemaExprDepth(fn.ChildByFieldName("object"), ctx, depth+1)
		}
	}
	return "", false
}

func (f *sourceFile) classifyLoopAnnotationsArg(n *sitter.Node, ctx *staticLoopCtx, spec *loopRegSpec) bool {
	if n == nil || ctx == nil || f.remaining < 0 {
		return false
	}
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	if f.classifyLoopExpr(u, ctx) == loopFieldAnnotations {
		spec.hasAnn = true
		return true
	}
	if kind(u) != "object" || f.mutated[u.Id()] {
		return false
	}
	recognized := false
	for item := range children(u) {
		if f.remaining < 0 {
			return false
		}
		switch item.Kind() {
		case "spread_element":
			if f.classifyLoopExpr(first(item), ctx) != loopFieldAnnotations {
				return false
			}
			recognized = true
		case "pair":
			key := f.propertyKeyText(item.ChildByFieldName("key"))
			val := item.ChildByFieldName("value")
			switch key {
			case "title":
				switch {
				case f.classifyLoopExpr(val, ctx) == loopFieldTitle:
					spec.annotationsTitleFromTitle = true
					recognized = true
				case f.constString(val) != nil:
					recognized = true
				default:
					return false
				}
			case "readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint":
				if f.classifyLoopExpr(val, ctx) == loopFieldAnnotations {
					recognized = true
					continue
				}
				switch kind(unwrapExpr(val)) {
				case "true", "false":
					recognized = true
				default:
					return false
				}
			default:
				return false
			}
		case "shorthand_property_identifier":
			key := f.text(item)
			if key == "title" && ctx.destructured[key] == loopFieldTitle {
				spec.annotationsTitleFromTitle = true
				recognized = true
				continue
			}
			return false
		default:
			return false
		}
	}
	if recognized {
		spec.hasAnn = true
	}
	return recognized
}

func (f *sourceFile) loopHandlerRefExpr(n *sitter.Node, ctx *staticLoopCtx) (string, bool, bool) {
	u := unwrapExpr(n)
	if u == nil || ctx == nil {
		return "", false, false
	}
	if kind(u) == "identifier" && ctx.bindingDrafts != nil {
		if b := ctx.bindingDrafts[f.text(u)]; b != nil {
			if b.use != loopBindingUnused && b.use != loopBindingHandler {
				return "", false, false
			}
			b.use = loopBindingHandler
			return b.name, false, true
		}
	}
	if f.classifyLoopExpr(u, ctx) == loopFieldHandler {
		return "", true, true
	}
	return "", false, false
}

func (f *sourceFile) findLoopHandlerRefInCallback(fn *sitter.Node, ctx *staticLoopCtx) (string, bool, bool) {
	if fn == nil || ctx == nil || f.remaining < 0 {
		return "", false, false
	}
	found := false
	var binding string
	var field bool
	invalid := false
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || invalid {
			return
		}
		if depth > maxDepth || f.remaining < 0 {
			invalid = true
			return
		}
		f.remaining--
		if n.Id() != fn.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
			return
		}
		if kind(n) == "call_expression" {
			callee := unwrapExpr(n.ChildByFieldName("function"))
			if b, fld, ok := f.loopHandlerRefExpr(callee, ctx); ok {
				if found && (binding != b || field != fld) {
					invalid = true
					return
				}
				binding, field, found = b, fld, true
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(fn, 0)
	if invalid || !found || f.remaining < 0 {
		return "", false, false
	}
	return binding, field, true
}

func (f *sourceFile) classifyLoopHandlerArg(n *sitter.Node, ctx *staticLoopCtx, draft *loopParseDraft) bool {
	if n == nil || ctx == nil || draft == nil || f.remaining < 0 {
		return false
	}
	if binding, field, ok := f.loopHandlerRefExpr(n, ctx); ok {
		draft.innerPlan = loopHandlerPlan{
			wrapKind:     loopWrapDirect,
			innerBinding: binding,
			innerField:   field,
			innerPos:     1,
		}
		return true
	}
	u := unwrapExpr(n)
	if kind(u) == "call_expression" {
		if u.ChildByFieldName("optional_chain") != nil {
			return false
		}
		argsNode := u.ChildByFieldName("arguments")
		if kind(argsNode) != "arguments" {
			return false
		}
		var arg *sitter.Node
		count := 0
		for a := range children(argsNode) {
			if kind(a) == "spread_element" {
				return false
			}
			count++
			arg = a
		}
		if count != 1 {
			return false
		}
		binding, field, ok := f.loopHandlerRefExpr(arg, ctx)
		if !ok {
			return false
		}
		draft.innerPlan = loopHandlerPlan{
			wrapKind:     loopWrapCall,
			innerBinding: binding,
			innerField:   field,
			innerPos:     1,
		}
		draft.wrapper = &loopWrapperDraft{kind: loopWrapCall, node: u, innerNode: arg}
		return true
	}
	if isFunction(u) {
		binding, field, ok := f.findLoopHandlerRefInCallback(u, ctx)
		if !ok {
			return false
		}
		draft.innerPlan = loopHandlerPlan{
			wrapKind:     loopWrapForwardingCallback,
			innerBinding: binding,
			innerField:   field,
			innerPos:     1,
		}
		draft.wrapper = &loopWrapperDraft{kind: loopWrapForwardingCallback, node: u}
		return true
	}
	return false
}

func (f *sourceFile) loopTableSourceInfo(n *sitter.Node) (importRef, bool, bool) {
	if n == nil {
		return importRef{}, false, false
	}
	u := unwrapExpr(n)
	if kind(u) == "identifier" || kind(u) == "member_expression" {
		if ref := f.importRefs[u.Id()]; ref.file != "" {
			if f.isMutatedImport(ref) {
				return importRef{}, true, false
			}
			return ref, true, true
		}
	}
	resolved, ref, _ := f.resolveConstOrImport(u, constTrail{})
	if ref.file != "" {
		if f.isMutatedImport(ref) {
			return importRef{}, true, false
		}
		return ref, true, true
	}
	if kind(u) == "member_expression" {
		if ref := f.importRefs[u.Id()]; ref.file != "" {
			if f.isMutatedImport(ref) {
				return importRef{}, true, false
			}
			return ref, true, true
		}
	}
	if resolved == nil {
		return importRef{}, false, false
	}
	return importRef{}, false, true
}

func (f *sourceFile) finalizeLoopSpec(spec *loopRegSpec) (*loopRegSpec, bool) {
	if spec == nil {
		return nil, false
	}
	out := *spec
	if spec.draft == nil {
		out.draft = nil
		return &out, true
	}
	draft := spec.draft
	out.draft = nil
	ctx := draft.ctx
	out.bindings = make([]loopBinding, 0, len(draft.bindings))
	bindingNames := make(map[string]loopBindingUse, len(draft.bindings))
	for _, bd := range draft.bindings {
		if bd == nil || bd.name == "" || bd.tableNode == nil || ctx == nil || ctx.bindingDrafts[bd.name] != bd {
			continue
		}
		use := bd.use
		if use == loopBindingUnused {
			use = loopBindingMetadata
		}
		b := loopBinding{name: bd.name, keyField: bd.keyField, use: use}
		switch use {
		case loopBindingHandler:
			hm := f.buildHandlerMapExpr(bd.tableNode, constTrail{}, 0, false)
			if hm == nil {
				return nil, false
			}
			b.handlerMap = hm
		case loopBindingSchema:
			ref, isImport, valid := f.loopTableSourceInfo(bd.tableNode)
			if !valid {
				return nil, false
			}
			if isImport {
				b.schemaRef = ref
			} else {
				tbl := f.buildSchemaTableExportFromNode(bd.tableNode, constTrail{}, 0)
				if len(tbl) == 0 {
					return nil, false
				}
				b.schemaTable = tbl
			}
		}
		out.bindings = append(out.bindings, b)
		bindingNames[b.name] = use
	}
	plan := draft.innerPlan
	if plan.wrapKind == loopWrapDirect && plan.innerBinding == "" && !plan.innerField {
		plan.innerField = true
		plan.innerPos = 1
	}
	if plan.innerBinding != "" {
		if bindingNames[plan.innerBinding] != loopBindingHandler {
			return nil, false
		}
	} else if !plan.innerField {
		return nil, false
	}
	if plan.innerPos < 1 {
		plan.innerPos = 1
	}
	if out.schemaBinding != "" && bindingNames[out.schemaBinding] != loopBindingSchema {
		return nil, false
	}
	if draft.wrapper != nil {
		var ok bool
		switch draft.wrapper.kind {
		case loopWrapCall:
			plan, ok = f.finalizeLoopWrapperCall(draft.wrapper, ctx, plan)
		case loopWrapForwardingCallback:
			plan, ok = f.finalizeLoopForwardingCallback(draft.wrapper, ctx, plan)
		default:
			ok = false
		}
		if !ok {
			return nil, false
		}
	}
	out.handlerPlan = plan
	return &out, true
}

func (f *sourceFile) loopHandlerResolver(ctx *staticLoopCtx, innerBinding string, innerField bool) func(*sitter.Node) (wrapperArgSource, bool) {
	return func(n *sitter.Node) (wrapperArgSource, bool) {
		u := unwrapExpr(n)
		if u == nil || ctx == nil {
			return wrapperArgSource{}, false
		}
		if innerBinding != "" {
			if kind(u) == "identifier" && f.text(u) == innerBinding {
				return wrapperArgSource{kind: wrapSrcParam}, true
			}
			return wrapperArgSource{}, false
		}
		if !innerField {
			return wrapperArgSource{}, false
		}
		if kind(u) == "identifier" && ctx.destructured[f.text(u)] == loopFieldHandler {
			return wrapperArgSource{kind: wrapSrcParam}, true
		}
		if kind(u) == "member_expression" && ctx.itemVar != "" {
			obj := unwrapExpr(u.ChildByFieldName("object"))
			if kind(obj) == "identifier" && f.text(obj) == ctx.itemVar &&
				mapDescriptorFieldName(f.text(u.ChildByFieldName("property"))) == loopFieldHandler {
				return wrapperArgSource{kind: wrapSrcParam}, true
			}
		}
		return wrapperArgSource{}, false
	}
}

func (f *sourceFile) loopWrapperParamName(fn *sitter.Node) string {
	if fn == nil {
		return ""
	}
	if single := fn.ChildByFieldName("parameter"); single != nil {
		pat := single
		if kind(pat) == "required_parameter" || kind(pat) == "optional_parameter" {
			pat = pat.ChildByFieldName("pattern")
		}
		if kind(pat) == "identifier" {
			return f.text(pat)
		}
		return ""
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return ""
	}
	name := ""
	count := 0
	for param := range children(params) {
		count++
		pat := param
		if kind(pat) == "required_parameter" || kind(pat) == "optional_parameter" {
			pat = pat.ChildByFieldName("pattern")
		}
		if kind(pat) != "identifier" {
			return ""
		}
		name = f.text(pat)
	}
	if count != 1 {
		return ""
	}
	return name
}

func (f *sourceFile) finalizeLoopWrapperCall(draft *loopWrapperDraft, ctx *staticLoopCtx, plan loopHandlerPlan) (loopHandlerPlan, bool) {
	if draft == nil || draft.node == nil || draft.innerNode == nil || ctx == nil || f.remaining < 0 {
		return plan, false
	}
	call := unwrapExpr(draft.node)
	if kind(call) != "call_expression" || call.ChildByFieldName("optional_chain") != nil {
		return plan, false
	}
	resolver := f.loopHandlerResolver(ctx, plan.innerBinding, plan.innerField)
	argsNode := call.ChildByFieldName("arguments")
	if kind(argsNode) != "arguments" {
		return plan, false
	}
	argCount := 0
	var onlyArg *sitter.Node
	for a := range children(argsNode) {
		if kind(a) == "spread_element" {
			return plan, false
		}
		argCount++
		onlyArg = a
	}
	if argCount != 1 || onlyArg == nil || onlyArg.Id() != draft.innerNode.Id() {
		return plan, false
	}
	if _, ok := resolver(onlyArg); !ok {
		return plan, false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if callee == nil {
		return plan, false
	}
	var localFn *sitter.Node
	unknown := false
	switch kind(callee) {
	case "identifier":
		if f.importRefs[callee.Id()].file != "" {
			unknown = true
		} else {
			if fn := f.nodeFuncNodes[callee.Id()]; fn != nil && isFunction(fn) {
				localFn = fn
			}
			if localFn == nil {
				if cv := unwrapExpr(f.constantValue(callee)); cv != nil && isFunction(cv) {
					localFn = cv
				}
			}
			if localFn == nil {
				unknown = true
			}
		}
	case "member_expression":
		unknown = true
	default:
		return plan, false
	}
	if unknown {
		plan.innerPos = 1
		plan.wrapperBody = nil
		return plan, true
	}
	if f.mutated[localFn.Id()] || f.mutatedFns[localFn.Id()] {
		return plan, false
	}
	nameSrc := wrapperArgSource{kind: wrapSrcParamField, field: "\x00"}
	if _, pos, ok := f.matchHandlerWrapperCall(nil, call, unwrapExpr, resolver, nameSrc); ok && pos >= 1 {
		plan.innerPos = pos
		plan.wrapperBody = nil
		return plan, true
	}
	if bodyHasRiskyBehavior(f.bodies[localFn.Id()]) {
		return plan, false
	}
	retCb := unwrapExpr(f.singleReturnExpr(localFn))
	if !isFunction(retCb) {
		return plan, false
	}
	paramName := f.loopWrapperParamName(localFn)
	if paramName == "" {
		return plan, false
	}
	resolveWrapParam := func(n *sitter.Node) (wrapperArgSource, bool) {
		u := unwrapExpr(n)
		if kind(u) == "identifier" && f.text(u) == paramName {
			return wrapperArgSource{kind: wrapSrcParam}, true
		}
		return wrapperArgSource{}, false
	}
	_, pos, ok := f.matchForwardingCallbackAllowRisk(retCb, resolveWrapParam)
	if !ok || pos < 1 {
		return plan, false
	}
	wb := f.bodies[retCb.Id()]
	if wb == nil || !bodyHasRiskyBehavior(wb) {
		return plan, false
	}
	plan.innerPos = pos
	plan.wrapperBody = wb
	return plan, true
}

func (f *sourceFile) finalizeLoopForwardingCallback(draft *loopWrapperDraft, ctx *staticLoopCtx, plan loopHandlerPlan) (loopHandlerPlan, bool) {
	if draft == nil || draft.node == nil || ctx == nil || f.remaining < 0 {
		return plan, false
	}
	cb := unwrapExpr(draft.node)
	if !isFunction(cb) {
		return plan, false
	}
	resolver := f.loopHandlerResolver(ctx, plan.innerBinding, plan.innerField)
	_, pos, ok := f.matchForwardingCallbackAllowRisk(cb, resolver)
	if !ok || pos < 1 {
		return plan, false
	}
	body := f.bodies[cb.Id()]
	if body == nil {
		return plan, false
	}
	plan.innerPos = pos
	if bodyHasRiskyBehavior(body) {
		plan.wrapperBody = body
	} else {
		plan.wrapperBody = nil
	}
	return plan, true
}

func (f *sourceFile) matchStaticLoopForOf(n *sitter.Node) *staticLoopCtx {
	if kind(n) != "for_in_statement" || !hasToken(n, "of") {
		return nil
	}
	listNode := n.ChildByFieldName("right")
	if listNode == nil {
		return nil
	}
	left := n.ChildByFieldName("left")
	itemVar, destructured := f.extractLoopPattern(left)
	if itemVar == "" && len(destructured) == 0 {
		return nil
	}
	return &staticLoopCtx{
		node:         n,
		listNode:     listNode,
		itemVar:      itemVar,
		destructured: destructured,
		bodyNode:     n.ChildByFieldName("body"),
	}
}

func (f *sourceFile) matchStaticLoopForEach(call *sitter.Node) *staticLoopCtx {
	if kind(call) != "call_expression" {
		return nil
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "forEach" {
		return nil
	}
	cb := unwrapExpr(onlyArgument(call.ChildByFieldName("arguments")))
	if kind(cb) != "arrow_function" && kind(cb) != "function_expression" {
		return nil
	}
	var param *sitter.Node
	if p := cb.ChildByFieldName("parameter"); p != nil {
		param = p
	} else {
		params := cb.ChildByFieldName("parameters")
		if params != nil {
			param = first(params)
		}
	}
	itemVar, destructured := f.extractLoopPattern(param)
	if itemVar == "" && len(destructured) == 0 {
		return nil
	}
	return &staticLoopCtx{
		node:         call,
		listNode:     fn.ChildByFieldName("object"),
		itemVar:      itemVar,
		destructured: destructured,
		bodyNode:     cb.ChildByFieldName("body"),
	}
}

func (f *sourceFile) extractLoopPattern(n *sitter.Node) (string, map[string]loopBodyField) {
	if n == nil {
		return "", nil
	}
	switch n.Kind() {
	case "required_parameter", "optional_parameter":
		return f.extractLoopPattern(n.ChildByFieldName("pattern"))
	case "lexical_declaration", "variable_declaration":
		decl := first(n)
		if kind(decl) == "variable_declarator" {
			return f.extractLoopPattern(decl.ChildByFieldName("name"))
		}
	case "identifier":
		return f.text(n), nil
	case "array_pattern":
		var elems []*sitter.Node
		for el := range children(n) {
			elems = append(elems, el)
		}
		if len(elems) != 2 || kind(elems[0]) != "identifier" || kind(elems[1]) != "identifier" {
			return "", nil
		}
		keyName, valName := f.text(elems[0]), f.text(elems[1])
		if keyName == "" || valName == "" {
			return "", nil
		}
		return valName, map[string]loopBodyField{keyName: loopFieldName}
	case "object_pattern":
		m := make(map[string]loopBodyField)
		for field := range children(n) {
			key := f.pairPatternKey(field)
			local := field
			if kind(local) == "pair_pattern" {
				local = local.ChildByFieldName("value")
			}
			if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
				local = local.ChildByFieldName("left")
			}
			if key == "" || (kind(local) != "identifier" && kind(local) != "shorthand_property_identifier_pattern") {
				return "", nil
			}
			lf := mapDescriptorFieldName(key)
			if lf == loopFieldNone {
				continue
			}
			m[f.text(local)] = lf
		}
		if len(m) > 0 {
			return "", m
		}
	}
	return "", nil
}

func mapDescriptorFieldName(key string) loopBodyField {
	switch key {
	case "name":
		return loopFieldName
	case "description":
		return loopFieldDescription
	case "title":
		return loopFieldTitle
	case "inputSchema", "schema", "parameters", "params", "shape":
		return loopFieldSchema
	case "annotations":
		return loopFieldAnnotations
	case "handler", "execute", "callback", "fn", "run", "call", "createHandler":
		return loopFieldHandler
	default:
		return loopFieldNone
	}
}

func (f *sourceFile) classifyLoopExpr(n *sitter.Node, ctx *staticLoopCtx) loopBodyField {
	u := unwrapExpr(n)
	if u == nil || ctx == nil {
		return loopFieldNone
	}
	switch u.Kind() {
	case "identifier", "shorthand_property_identifier":
		name := f.text(u)
		if ctx.itemVar != "" && name == ctx.itemVar {
			return loopFieldWhole
		}
		if lf, ok := ctx.destructured[name]; ok {
			return lf
		}
	case "member_expression":
		obj := unwrapExpr(u.ChildByFieldName("object"))
		if ctx.itemVar != "" && kind(obj) == "identifier" && f.text(obj) == ctx.itemVar {
			return mapDescriptorFieldName(f.text(u.ChildByFieldName("property")))
		}
	}
	return loopFieldNone
}

func (f *sourceFile) findEnclosingStaticLoop(call *sitter.Node) *staticLoopCtx {
	var found *staticLoopCtx
	for p := call.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "for_statement", "while_statement", "do_statement":
			return nil
		case "for_in_statement":
			if found != nil {
				return nil // Nested loop: reject!
			}
			found = f.matchStaticLoopForOf(p)
			if found == nil {
				return nil
			}
		case "call_expression":
			fn := p.ChildByFieldName("function")
			if kind(fn) == "member_expression" {
				prop := f.text(fn.ChildByFieldName("property"))
				if prop == "map" {
					return nil
				}
				if prop == "forEach" {
					if found != nil {
						return nil // Nested loop: reject!
					}
					found = f.matchStaticLoopForEach(p)
					if found == nil {
						return nil
					}
				}
			}
		}
	}
	return found
}

func (f *sourceFile) classifyWrapperLoopExpr(n *sitter.Node, ctx *staticLoopCtx) loopBodyField {
	if fld := f.classifyLoopExpr(n, ctx); fld != loopFieldNone {
		return fld
	}
	u := unwrapExpr(n)
	if kind(u) != "call_expression" {
		return loopFieldNone
	}
	if info, ok := f.zodCalls[u.Id()]; ok && info.method == "object" {
		inner := onlyArgument(u.ChildByFieldName("arguments"))
		if inner != nil && f.classifyWrapperLoopExpr(inner, ctx) == loopFieldSchema {
			return loopFieldSchema
		}
	}
	fn := unwrapExpr(u.ChildByFieldName("function"))
	if kind(fn) == "member_expression" {
		method := f.text(fn.ChildByFieldName("property"))
		if f.isZodModifier(method) || method == "strict" || method == "passthrough" || method == "strip" {
			if f.classifyWrapperLoopExpr(fn.ChildByFieldName("object"), ctx) == loopFieldSchema {
				return loopFieldSchema
			}
		}
	}
	return loopFieldNone
}

func (f *sourceFile) loopCallbackForwardsHandler(fn *sitter.Node, ctx *staticLoopCtx) bool {
	if fn == nil || ctx == nil || bodyHasRiskyBehavior(f.bodies[fn.Id()]) {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	found := false
	invalid := false
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || invalid {
			return
		}
		if depth > maxDepth || f.remaining < 0 {
			invalid = true
			return
		}
		f.remaining--
		if n.Id() != fn.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration" || kind(n) == "abstract_class_declaration") {
			if f.subtreeHasBodyRisk(n, depth) {
				invalid = true
			}
			return
		}
		if n.Kind() == "call_expression" {
			callee := unwrapExpr(n.ChildByFieldName("function"))
			if kind(callee) == "identifier" && ctx.destructured[f.text(callee)] == loopFieldHandler {
				found = true
			}
			if kind(callee) == "member_expression" && ctx.itemVar != "" {
				obj := unwrapExpr(callee.ChildByFieldName("object"))
				if kind(obj) == "identifier" && f.text(obj) == ctx.itemVar &&
					mapDescriptorFieldName(f.text(callee.ChildByFieldName("property"))) == loopFieldHandler {
					found = true
				}
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	return found && !invalid && f.remaining >= 0
}

func (f *sourceFile) matchStaticWrapperLoopCall(call *sitter.Node) (*loopRegSpec, *toolListExpr) {
	if call == nil || f.remaining < 0 {
		return nil, nil
	}
	ctx := f.findEnclosingStaticLoop(call)
	if ctx == nil {
		return nil, nil
	}
	argsNode := call.ChildByFieldName("arguments")
	if kind(argsNode) != "arguments" {
		return nil, nil
	}
	var args []*sitter.Node
	for arg := range children(argsNode) {
		if kind(arg) == "spread_element" {
			return nil, nil
		}
		args = append(args, arg)
	}
	if len(args) != 3 {
		return nil, nil
	}
	if f.classifyWrapperLoopExpr(args[0], ctx) != loopFieldName {
		return nil, nil
	}
	spec := &loopRegSpec{method: "registerTool"}
	if f.classifyWrapperLoopExpr(args[1], ctx) == loopFieldWhole {
		spec.hasConfig = true
	} else {
		cfgNode := unwrapExpr(args[1])
		if kind(cfgNode) == "object" {
			obj := f.object(cfgNode)
			if !obj.complete {
				return nil, nil
			}
			for _, key := range slices.Sorted(maps.Keys(obj.values)) {
				val := obj.values[key]
				switch key {
				case "description":
					if f.classifyWrapperLoopExpr(val, ctx) != loopFieldDescription {
						return nil, nil
					}
					spec.hasDesc = true
				case "title":
					if f.classifyWrapperLoopExpr(val, ctx) != loopFieldTitle {
						return nil, nil
					}
					spec.hasTitle = true
				case "inputSchema", "schema", "parameters":
					if f.classifyWrapperLoopExpr(val, ctx) != loopFieldSchema {
						return nil, nil
					}
					if spec.hasSchema {
						return nil, nil
					}
					spec.hasSchema = true
					spec.schemaKey = key
				case "annotations":
					if f.classifyWrapperLoopExpr(val, ctx) != loopFieldAnnotations {
						return nil, nil
					}
					spec.hasAnn = true
				case "outputSchema":
					spec.hasOutputSchema = true
					if raw := f.captureRawJSONSchema(val); len(raw) > 0 {
						spec.staticOutputSchema = raw
					}
				case "_meta", "icons", "execution":
				default:
					return nil, nil
				}
			}
		} else if binding, ok := f.classifyLoopSchemaArg(args[1], ctx); ok && binding == "" {
			spec.arg1IsSchema = true
			spec.hasSchema = true
		} else {
			return nil, nil
		}
	}
	handler := args[2]
	if f.classifyWrapperLoopExpr(handler, ctx) == loopFieldHandler {
		spec.handlerPlan = loopHandlerPlan{wrapKind: loopWrapDirect, innerField: true, innerPos: 1}
	} else {
		u := unwrapExpr(handler)
		if !isFunction(u) || !f.loopCallbackForwardsHandler(u, ctx) {
			return nil, nil
		}
		spec.handlerPlan = loopHandlerPlan{wrapKind: loopWrapForwardingCallback, innerField: true, innerPos: 1}
	}
	listExpr := f.buildToolListExpr(ctx.listNode, constTrail{}, 0, false)
	if listExpr == nil {
		return nil, nil
	}
	return spec, listExpr
}

func mergeWrapperLoopSpec(base *loopRegSpec, spec *regWrapperSpec) (loopRegSpec, bool) {
	if base == nil || spec == nil {
		return loopRegSpec{}, false
	}
	if spec.nameSrc != (wrapperArgSource{kind: wrapSrcParam, paramIdx: 0}) {
		return loopRegSpec{}, false
	}
	if spec.handlerSrc != (wrapperArgSource{kind: wrapSrcParam, paramIdx: 2}) {
		return loopRegSpec{}, false
	}
	out := *base
	out.method = spec.method
	handlerPos := spec.handlerPos
	if handlerPos < 1 {
		handlerPos = 1
	}
	if handlerPos > 1 {
		if out.handlerPlan.wrapKind == loopWrapForwardingCallback {
			return loopRegSpec{}, false
		}
		out.handlerPlan.innerField = true
		out.handlerPlan.innerPos = handlerPos
	}

	cloneStr := func(p *string) *string {
		if p == nil {
			return nil
		}
		s := *p
		return &s
	}

	switch spec.method {
	case "registerTool":
		if spec.configWholeSrc.kind != wrapSrcNone {
			if out.arg1IsSchema || spec.configWholeSrc != (wrapperArgSource{kind: wrapSrcParam, paramIdx: 1}) {
				return loopRegSpec{}, false
			}
			out.hasConfig = base.hasConfig
			out.configWholeExcluded = slices.Clone(spec.configWholeExcluded)
			if slices.Contains(out.configWholeExcluded, "description") {
				out.hasDesc = false
			}
			if slices.Contains(out.configWholeExcluded, "title") {
				out.hasTitle = false
			}
			if slices.Contains(out.configWholeExcluded, "annotations") {
				out.hasAnn = false
				out.annotationsTitleFromTitle = false
			}
			if slices.Contains(out.configWholeExcluded, "inputSchema") {
				out.hasSchema = false
			}
			if slices.Contains(out.configWholeExcluded, "outputSchema") {
				out.hasOutputSchema = false
				out.staticOutputSchema = nil
			}
			return out, true
		}

		out.hasConfig = false
		out.hasDesc = false
		if spec.hasDesc {
			switch {
			case spec.descSrc.kind == wrapSrcNone:
				if spec.staticDesc != nil {
					out.hasDesc = true
					out.staticDesc = cloneStr(spec.staticDesc)
				}
			case !out.arg1IsSchema && spec.descSrc == (wrapperArgSource{kind: wrapSrcParamField, paramIdx: 1, field: "description"}):
				if base.hasConfig || base.hasDesc || spec.descDefault != nil {
					out.hasDesc = true
					out.descDefault = cloneStr(spec.descDefault)
				}
			default:
				return loopRegSpec{}, false
			}
		}

		out.hasTitle = false
		if spec.hasTitle {
			switch {
			case spec.titleSrc.kind == wrapSrcNone:
				if spec.staticTitle != nil {
					out.hasTitle = true
					out.staticTitle = cloneStr(spec.staticTitle)
				}
			case !out.arg1IsSchema && spec.titleSrc == (wrapperArgSource{kind: wrapSrcParamField, paramIdx: 1, field: "title"}):
				if base.hasConfig || base.hasTitle || spec.titleDefault != nil {
					out.hasTitle = true
					out.titleDefault = cloneStr(spec.titleDefault)
				}
			default:
				return loopRegSpec{}, false
			}
		}

		out.hasAnn = false
		if spec.hasAnn {
			switch {
			case spec.annSrc.kind == wrapSrcNone:
				out.annotationsTitleFromTitle = false
				if spec.staticAnn != nil {
					out.hasAnn = true
					out.staticAnn = spec.staticAnn
				}
			case !out.arg1IsSchema && spec.annSrc == (wrapperArgSource{kind: wrapSrcParamField, paramIdx: 1, field: "annotations"}):
				if base.hasConfig || base.hasAnn {
					out.hasAnn = true
				}
			default:
				return loopRegSpec{}, false
			}
		} else {
			out.annotationsTitleFromTitle = false
		}

		out.hasSchema = false
		if spec.hasSchema {
			switch {
			case spec.schemaSrc.kind == wrapSrcNone:
				if spec.staticSchema != nil {
					out.hasSchema = true
					out.staticSchema = spec.staticSchema
				}
			case spec.schemaSrc == (wrapperArgSource{kind: wrapSrcParam, paramIdx: 1}):
				if !out.arg1IsSchema {
					return loopRegSpec{}, false
				}
				out.hasSchema = true
			case !out.arg1IsSchema && spec.schemaSrc.kind == wrapSrcParamField && spec.schemaSrc.paramIdx == 1:
				switch spec.schemaSrc.field {
				case "inputSchema", "schema", "parameters":
					if base.hasSchema && base.schemaKey != spec.schemaSrc.field {
						return loopRegSpec{}, false
					}
					if base.hasConfig || base.hasSchema {
						out.hasSchema = true
					}
				case "params", "shape":
					if !base.hasConfig {
						return loopRegSpec{}, false
					}
					out.hasSchema = true
				default:
					return loopRegSpec{}, false
				}
			default:
				return loopRegSpec{}, false
			}
		}
		if spec.hasOutputSchema {
			out.hasOutputSchema = true
			if spec.outputSchemaSrc.kind == wrapSrcNone && len(spec.staticOutputSchema) > 0 {
				out.staticOutputSchema = slices.Clone(spec.staticOutputSchema)
			}
		}
		return out, true

	case "tool":
		if len(spec.toolMidArgs) > 3 {
			return loopRegSpec{}, false
		}
		out.hasConfig = false
		out.hasDesc = false
		out.hasTitle = false
		out.hasAnn = false
		out.hasSchema = false
		out.annotationsTitleFromTitle = false
		sawDesc, sawSchema, sawAnn := false, false, false
		for i, mid := range spec.toolMidArgs {
			switch mid.kind {
			case wrapMidStaticString:
				if i != 0 || sawDesc {
					return loopRegSpec{}, false
				}
				s := mid.staticStr
				out.hasDesc = true
				out.staticDesc = &s
				sawDesc = true
			case wrapMidStaticSchema:
				if sawSchema || sawAnn {
					return loopRegSpec{}, false
				}
				out.hasSchema = true
				out.staticSchema = mid.schema
				sawSchema = true
			case wrapMidStaticAnn:
				if sawAnn {
					return loopRegSpec{}, false
				}
				out.hasAnn = true
				out.staticAnn = mid.ann
				sawAnn = true
			case wrapMidParam:
				switch {
				case mid.src == (wrapperArgSource{kind: wrapSrcParam, paramIdx: 1}):
					if !out.arg1IsSchema || sawSchema || sawAnn {
						return loopRegSpec{}, false
					}
					out.hasSchema = true
					sawSchema = true
				case !out.arg1IsSchema && mid.src.kind == wrapSrcParamField && mid.src.paramIdx == 1:
					switch mid.src.field {
					case "description":
						if i != 0 || sawDesc {
							return loopRegSpec{}, false
						}
						if base.hasConfig || base.hasDesc {
							out.hasDesc = true
						}
						sawDesc = true
					case "inputSchema", "schema", "parameters":
						if sawSchema || sawAnn {
							return loopRegSpec{}, false
						}
						if base.hasSchema && base.schemaKey != mid.src.field {
							return loopRegSpec{}, false
						}
						if base.hasConfig || base.hasSchema {
							out.hasSchema = true
						}
						sawSchema = true
					case "annotations":
						if sawAnn {
							return loopRegSpec{}, false
						}
						if base.hasConfig || base.hasAnn {
							out.hasAnn = true
						}
						sawAnn = true
					default:
						return loopRegSpec{}, false
					}
				default:
					return loopRegSpec{}, false
				}
			default:
				return loopRegSpec{}, false
			}
		}
		return out, true
	}
	return loopRegSpec{}, false
}

func (f *sourceFile) classifyLoopSchemaArg(n *sitter.Node, ctx *staticLoopCtx) (string, bool) {
	return f.classifyLoopSchemaExprDepth(n, ctx, 0)
}

func (f *sourceFile) matchStaticLoopReg(call *sitter.Node, method string) (*loopRegSpec, *sitter.Node) {
	if method != "registerTool" && method != "tool" && method != "addTool" {
		return nil, nil
	}
	ctx := f.findEnclosingStaticLoop(call)
	if ctx == nil {
		return nil, nil
	}
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return nil, nil
	}
	var argNodes []*sitter.Node
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			return nil, nil
		}
		argNodes = append(argNodes, arg)
	}
	draft := &loopParseDraft{ctx: ctx}
	if !f.scanLoopBodyBindings(call, ctx, draft) {
		return nil, nil
	}
	spec := &loopRegSpec{method: method, draft: draft}
	setSchemaBinding := func(binding string) bool {
		if binding == "" {
			return true
		}
		if spec.schemaBinding != "" && spec.schemaBinding != binding {
			return false
		}
		spec.schemaBinding = binding
		return true
	}
	switch method {
	case "addTool":
		if len(argNodes) != 1 {
			return nil, nil
		}
		if f.classifyLoopExpr(argNodes[0], ctx) == loopFieldWhole {
			spec.wholeObject = true
			return spec, ctx.listNode
		}
		if kind(unwrapExpr(argNodes[0])) == "object" {
			obj := f.object(argNodes[0])
			handlerNode := descriptorHandlerNode(obj)
			if !obj.complete || f.classifyLoopExpr(obj.values["name"], ctx) != loopFieldName ||
				handlerNode == nil || !f.classifyLoopHandlerArg(handlerNode, ctx, draft) {
				return nil, nil
			}
			for _, k := range slices.Sorted(maps.Keys(obj.values)) {
				v := obj.values[k]
				switch k {
				case "name", "execute", "handler", "callback", "fn", "run", "call", "createHandler":
				case "description":
					if f.classifyLoopExpr(v, ctx) != loopFieldDescription {
						return nil, nil
					}
					spec.hasDesc = true
				case "title":
					if f.classifyLoopExpr(v, ctx) != loopFieldTitle {
						return nil, nil
					}
					spec.hasTitle = true
				case "parameters", "inputSchema", "schema":
					binding, ok := f.classifyLoopSchemaArg(v, ctx)
					if !ok || !setSchemaBinding(binding) {
						return nil, nil
					}
					spec.hasSchema = true
				case "annotations":
					if !f.classifyLoopAnnotationsArg(v, ctx, spec) {
						return nil, nil
					}
				case "outputSchema":
					spec.hasOutputSchema = true
					if raw := f.captureRawJSONSchema(v); len(raw) > 0 {
						spec.staticOutputSchema = raw
					}
				case "_meta", "icons", "execution":
				default:
					return nil, nil
				}
			}
			return spec, ctx.listNode
		}
		return nil, nil

	case "registerTool":
		if len(argNodes) != 3 {
			return nil, nil
		}
		if f.classifyLoopExpr(argNodes[0], ctx) != loopFieldName ||
			!f.classifyLoopHandlerArg(argNodes[2], ctx, draft) {
			return nil, nil
		}
		if f.classifyLoopExpr(argNodes[1], ctx) == loopFieldWhole {
			spec.hasConfig = true
			return spec, ctx.listNode
		}
		if kind(unwrapExpr(argNodes[1])) == "object" {
			obj := f.object(argNodes[1])
			if !obj.complete {
				return nil, nil
			}
			for _, k := range slices.Sorted(maps.Keys(obj.values)) {
				v := obj.values[k]
				switch k {
				case "description":
					if f.classifyLoopExpr(v, ctx) != loopFieldDescription {
						return nil, nil
					}
					spec.hasDesc = true
				case "title":
					if f.classifyLoopExpr(v, ctx) != loopFieldTitle {
						return nil, nil
					}
					spec.hasTitle = true
				case "inputSchema", "schema", "parameters":
					binding, ok := f.classifyLoopSchemaArg(v, ctx)
					if !ok || !setSchemaBinding(binding) {
						return nil, nil
					}
					spec.hasSchema = true
				case "annotations":
					if !f.classifyLoopAnnotationsArg(v, ctx, spec) {
						return nil, nil
					}
				case "outputSchema":
					spec.hasOutputSchema = true
					if raw := f.captureRawJSONSchema(v); len(raw) > 0 {
						spec.staticOutputSchema = raw
					}
				case "_meta", "icons", "execution":
				default:
					return nil, nil
				}
			}
			return spec, ctx.listNode
		}
		return nil, nil

	case "tool":
		if len(argNodes) < 2 || len(argNodes) > 5 {
			return nil, nil
		}
		if f.classifyLoopExpr(argNodes[0], ctx) != loopFieldName ||
			!f.classifyLoopHandlerArg(argNodes[len(argNodes)-1], ctx, draft) {
			return nil, nil
		}
		for _, mid := range argNodes[1 : len(argNodes)-1] {
			switch f.classifyLoopExpr(mid, ctx) {
			case loopFieldDescription:
				spec.hasDesc = true
			case loopFieldTitle:
				spec.hasTitle = true
			case loopFieldSchema:
				spec.hasSchema = true
			case loopFieldAnnotations:
				spec.hasAnn = true
			default:
				if f.classifyLoopAnnotationsArg(mid, ctx, spec) {
					continue
				}
				binding, ok := f.classifyLoopSchemaArg(mid, ctx)
				if !ok || !setSchemaBinding(binding) {
					return nil, nil
				}
				spec.hasSchema = true
			}
		}
		return spec, ctx.listNode
	}
	return nil, nil
}
