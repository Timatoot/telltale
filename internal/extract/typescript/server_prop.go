package typescript

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const maxPropDepth = 4

func isCreateMcpHandlerQualified(q string) bool {
	switch q {
	case "@modelcontextprotocol/server.createMcpHandler", "@modelcontextprotocol/core.createMcpHandler",
		"@modelcontextprotocol/node.createMcpHandler",
		"agents/mcp.createMcpHandler", "agents/mcp/server.createMcpHandler":
		return true
	default:
		return false
	}
}

func (f *sourceFile) observeCreateMcpHandlerCall(call *sitter.Node, ref binding) {
	if call == nil || !isCreateMcpHandlerQualified(ref.qualified) {
		return
	}
	cb := unwrapExpr(first(call.ChildByFieldName("arguments")))
	if cb == nil || (kind(cb) != "arrow_function" && kind(cb) != "function_expression") {
		return
	}
	if f.mcpHandlerCallbacks == nil {
		f.mcpHandlerCallbacks = make(map[uintptr]serverInstanceKey)
	}
	if _, exists := f.mcpHandlerCallbacks[cb.Id()]; !exists {
		f.mcpHandlerCallbacks[cb.Id()] = f.instanceKey(call.Id())
	}
}

func (f *sourceFile) mcpHandlerCallbackBindsServer(fn, param *sitter.Node, pb binding) bool {
	if pb.role != unknown || param == nil {
		return false
	}
	var pattern, typeNode *sitter.Node
	switch kind(param) {
	case "required_parameter", "optional_parameter":
		pattern = param.ChildByFieldName("pattern")
		typeNode = param.ChildByFieldName("type")
	case "identifier":
		pattern = param
	default:
		return false
	}
	if kind(pattern) != "identifier" {
		return false
	}
	name := f.text(pattern)
	if f.callbackUsesRegistrationReceiver(fn, name) {
		return true
	}
	if typeNode == nil {
		return true
	}
	return !f.mcpHandlerRequestOrEnvType(typeNode)
}

func (f *sourceFile) mcpHandlerRequestOrEnvType(typeNode *sitter.Node) bool {
	if typeNode == nil {
		return false
	}
	for depth := 0; typeNode != nil && depth < 8; depth++ {
		if kind(typeNode) == "type_identifier" {
			break
		}
		typeNode = first(typeNode)
	}
	if typeNode == nil || kind(typeNode) != "type_identifier" {
		return false
	}
	raw := strings.ToLower(f.text(typeNode))
	return strings.Contains(raw, "request") || strings.Contains(raw, "env") ||
		strings.Contains(raw, "context") || raw == "req" || raw == "ctx" ||
		raw == "incomingmessage" || raw == "serverresponse"
}

func (f *sourceFile) callbackUsesRegistrationReceiver(fn *sitter.Node, paramName string) bool {
	if fn == nil || paramName == "" {
		return false
	}
	body := fn.ChildByFieldName("body")
	found := false
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || found || depth > 64 || f.remaining < 0 {
			return
		}
		f.remaining--
		if isFunction(n) && n.Id() != fn.Id() {
			return
		}
		if n.Kind() == "member_expression" {
			obj := unwrapExpr(n.ChildByFieldName("object"))
			if kind(obj) == "identifier" && f.text(obj) == paramName {
				switch f.text(n.ChildByFieldName("property")) {
				case "registerTool", "tool":
					found = true
					return
				}
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	return found
}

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
	constExprObject
	constExprImport
	constExprMember
	constExprTemplate
	constExprConcat
	constExprFallback
	constExprUnknown
)

type constExpr struct {
	kind        constExprKind
	str         string
	fields      map[string]*constExpr
	ref         importRef
	base        *constExpr
	member      string
	parts       []*constExpr
	paramSlot   propParamSlot
	defaultExpr *constExpr
}

type pendingDesc struct {
	toolIdx int
	field   string
	expr    *constExpr
}

type pendingBranch struct {
	key    role
	prefix bool
	reqPos int
	expr   *constExpr
	branch *model.Location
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
	role      role
	instance  serverInstanceKey
	ref       importRef
	localFnID uint64
	fnID      uint64
	paramIdx  int
	prop      string
	classID   uint64
	field     string
	unwrapLow bool
}

type serverExport struct {
	origin   serverOrigin
	fnID     uint64
	classID  uint64
	ctorFnID uint64
	imported importRef
}

type callArgOrigin struct {
	paramIdx int
	prop     string
	origin   serverOrigin
}

type callArgString struct {
	paramIdx int
	value    string
}

type callTargetKey struct {
	file string
	fnID uint64
}

type callSiteLiteralInfo struct {
	argCount  int
	argSpread bool
	lits      map[int]string
}

type fallbackValue struct {
	literal string
	unknown bool
}

type serverCallEdge struct {
	localFnID  uint64
	localClsID uint64
	imported   importRef
	isNew      bool
	resultCall bool
	args       []callArgOrigin
	argCount   int
	argSpread  bool
	stringArgs []callArgString
}

type fieldAssignEdge struct {
	classID uint64
	field   string
	origin  serverOrigin
}

type stagedModule struct {
	tools                   []model.ToolFact
	targets                 map[int]handlerRef
	targetPositions         map[int]int
	pendingSchemas          map[int]pendingSchema
	listings                map[int]dispatchKey
	dispatchers             map[serverInstanceKey]handlerRef
	resources               []model.ResourceFact
	resourceTargets         []resourceTarget
	resourceReaders         map[serverInstanceKey]handlerRef
	resourceLists           map[serverInstanceKey]bool
	prompts                 []model.PromptFact
	promptTargets           []promptTarget
	promptReaders           map[serverInstanceKey]handlerRef
	promptLists             map[serverInstanceKey]bool
	pendingPromptNames      map[int]*constExpr
	unresolvedPromptNames   map[int]bool
	pendingPromptFields     []promptPendingField
	pendingInstructions     []pendingInstruction
	pendingDescs            []pendingDesc
	pendingAnnotations      []pendingAnnotation
	pendingToolNames        map[int]*constExpr
	unresolvedToolNames     map[int]bool
	pendingListings         []pendingListing
	pendingLoops            []pendingLoopReg
	unresolvedRegistrations []model.UnresolvedRegistration
	unresolvedDescriptions  []model.UnresolvedDescription
}

type deferredReadResEntry struct {
	instance serverInstanceKey
	site     model.Location
}

type deferredRegistration struct {
	regOrder        int
	origin          serverOrigin
	originFile      string
	expectedRole    role
	fallbackGap     string
	fallbackRes     bool
	fallbackResList bool
	isReadResource  bool
	site            model.Location
	staged          stagedModule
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

func (f *sourceFile) unwrapConstObj(n *sitter.Node) *sitter.Node {
	n, _ = f.unwrapToolValue(n, false, false)
	return n
}

func (f *sourceFile) enumMemberValue(enumNode *sitter.Node, prop string) *sitter.Node {
	if kind(enumNode) != "enum_declaration" || f.mutated[enumNode.Id()] || prop == "" {
		return nil
	}
	body := enumNode.ChildByFieldName("body")
	if kind(body) != "enum_body" {
		return nil
	}
	for member := range children(body) {
		if member.Kind() != "enum_assignment" {
			continue
		}
		nameNode := member.ChildByFieldName("name")
		var memberName string
		switch kind(nameNode) {
		case "property_identifier":
			memberName = f.text(nameNode)
		case "string":
			if s := f.literal(nameNode); s != nil {
				memberName = *s
			}
		}
		if memberName == prop {
			return member.ChildByFieldName("value")
		}
	}
	return nil
}

func (f *sourceFile) constString(n *sitter.Node) *string {
	return f.constStringDepth(n, constTrail{}, 0)
}

func (f *sourceFile) constStringDepth(n *sitter.Node, trail constTrail, depth int) *string {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	n, trail = f.resolveConst(n, trail)
	if n == nil {
		return nil
	}
	if s := f.literal(n); s != nil {
		return s
	}
	switch kind(n) {
	case "template_string":
		return f.templateStringDepth(n, trail, depth)
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) != "+" {
			return nil
		}
		left := f.constStringDepth(n.ChildByFieldName("left"), trail, depth+1)
		if left == nil {
			return nil
		}
		right := f.constStringDepth(n.ChildByFieldName("right"), trail, depth+1)
		if right == nil {
			return nil
		}
		value, ok := joinConstStrings(*left, *right)
		if !ok {
			return nil
		}
		f.remaining -= len(value)
		if f.remaining < 0 {
			return nil
		}
		return &value
	case "member_expression", "subscript_expression":
		var prop string
		if kind(n) == "member_expression" {
			prop = f.text(n.ChildByFieldName("property"))
		} else {
			idx := f.constStringDepth(n.ChildByFieldName("index"), trail, depth+1)
			if idx == nil {
				return nil
			}
			prop = *idx
		}
		if prop == "" {
			return nil
		}
		objNode, nextTrail := f.resolveConst(n.ChildByFieldName("object"), trail)
		if objNode == nil {
			return nil
		}
		if kind(objNode) == "enum_declaration" {
			val := f.enumMemberValue(objNode, prop)
			if val == nil {
				return nil
			}
			f.remaining -= int(val.EndByte() - val.StartByte())
			if f.remaining < 0 {
				return nil
			}
			return f.constStringDepth(val, nextTrail, depth+1)
		}
		objNode = f.unwrapConstObj(objNode)
		if kind(objNode) != "object" || f.mutated[objNode.Id()] {
			return nil
		}
		obj := f.objectWithSpreads(objNode, func(operand *sitter.Node) fields {
			return f.constSpreadFields(operand, nextTrail, depth+1)
		})
		val := obj.values[prop]
		if val == nil {
			return nil
		}
		f.remaining -= int(val.EndByte() - val.StartByte())
		if f.remaining < 0 {
			return nil
		}
		return f.constStringDepth(val, nextTrail, depth+1)
	}
	return nil
}

// constSpreadFields expands an immutable const object spread operand into its
// field map, failing closed on cycles, mutation, or non-object operands.
func (f *sourceFile) constSpreadFields(operand *sitter.Node, trail constTrail, depth int) fields {
	if depth > maxConstDepth || f.remaining < 0 {
		return fields{}
	}
	resolved, nextTrail := f.resolveConst(operand, trail)
	if resolved == nil {
		return fields{}
	}
	objNode := f.unwrapConstObj(resolved)
	if kind(objNode) != "object" || f.mutated[resolved.Id()] || f.mutated[objNode.Id()] {
		return fields{}
	}
	return f.objectWithSpreads(objNode, func(inner *sitter.Node) fields {
		return f.constSpreadFields(inner, nextTrail, depth+1)
	})
}

func (f *sourceFile) observeFallbackParamBinary(n *sitter.Node, env *scope) {
	if n == nil || env == nil || f.remaining < 0 {
		return
	}
	op := f.text(n.ChildByFieldName("operator"))
	if op != "||" && op != "??" {
		return
	}
	left := unwrapExpr(n.ChildByFieldName("left"))
	if kind(left) != "identifier" && kind(left) != "shorthand_property_identifier" {
		return
	}
	b, ok := env.lookup(f.text(left))
	if !ok || b.mutable || b.origin.kind != originParam || b.origin.prop != "" {
		return
	}
	if b.origin.fnID == 0 {
		return
	}
	if f.fallbackParamSlots == nil {
		f.fallbackParamSlots = make(map[uintptr]propParamSlot)
	}
	if len(f.fallbackParamSlots) >= 256 {
		return
	}
	f.fallbackParamSlots[n.Id()] = propParamSlot{file: f.path, fnID: b.origin.fnID, paramIdx: b.origin.paramIdx}
}

func (f *sourceFile) templateStringDepth(n *sitter.Node, trail constTrail, depth int) *string {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	var out strings.Builder
	ok := f.templateParts(n, func(s string) bool {
		if out.Len() > maxConstStringBytes-len(s) {
			return false
		}
		out.WriteString(s)
		f.remaining -= len(s)
		return f.remaining >= 0
	}, func(expr *sitter.Node) bool {
		sub := f.constStringDepth(expr, trail, depth+1)
		if sub == nil || out.Len() > maxConstStringBytes-len(*sub) {
			return false
		}
		out.WriteString(*sub)
		f.remaining -= len(*sub)
		return f.remaining >= 0
	})
	if !ok {
		return nil
	}
	value := out.String()
	f.remaining -= 16 + len(value)
	if f.remaining < 0 {
		return nil
	}
	return &value
}

func (f *sourceFile) buildTemplateConstExpr(n *sitter.Node, trail constTrail, depth int) *constExpr {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	var parts []*constExpr
	var folded strings.Builder
	allConst := true
	ok := f.templateParts(n, func(s string) bool {
		if s == "" {
			return true
		}
		folded.WriteString(s)
		f.remaining -= 16 + len(s)
		if f.remaining < 0 {
			return false
		}
		parts = append(parts, &constExpr{kind: constExprString, str: s})
		return true
	}, func(expr *sitter.Node) bool {
		sub := f.buildConstExpr(expr, trail, depth+1, false)
		if sub == nil {
			return false
		}
		if sub.kind == constExprString {
			if folded.Len() > maxConstStringBytes-len(sub.str) {
				return false
			}
			folded.WriteString(sub.str)
			f.remaining -= len(sub.str)
			if f.remaining < 0 {
				return false
			}
		} else {
			allConst = false
		}
		parts = append(parts, sub)
		return true
	})
	if !ok || len(parts) > 64 {
		return nil
	}
	if allConst {
		value := folded.String()
		f.remaining -= 16 + len(value)
		if f.remaining < 0 {
			return nil
		}
		return &constExpr{kind: constExprString, str: value}
	}
	f.remaining -= 32 + len(parts)*16
	if f.remaining < 0 {
		return nil
	}
	return &constExpr{kind: constExprTemplate, parts: parts}
}

func (f *sourceFile) isMutatedImport(ref importRef) bool {
	if ref.file == "" {
		return false
	}
	return f.mutatedImports[ref] || f.mutatedImports[importRef{file: ref.file, name: "*"}]
}

func (f *sourceFile) buildConstExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *constExpr {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file != "" {
		if f.isMutatedImport(ref) {
			return nil
		}
		f.remaining -= 32 + len(ref.name)
		return &constExpr{kind: constExprImport, ref: ref}
	}
	if resolved == nil {
		return nil
	}
	if s := f.literal(resolved); s != nil {
		f.remaining -= 32 + len(*s)
		return &constExpr{kind: constExprString, str: *s}
	}
	if kind(resolved) == "template_string" {
		return f.buildTemplateConstExpr(resolved, nextTrail, depth)
	}
	if kind(resolved) == "enum_declaration" {
		if f.mutated[resolved.Id()] {
			return nil
		}
		body := resolved.ChildByFieldName("body")
		if kind(body) != "enum_body" {
			return nil
		}
		fields := make(map[string]*constExpr)
		for member := range children(body) {
			if member.Kind() != "enum_assignment" {
				continue
			}
			nameNode := member.ChildByFieldName("name")
			var memberName string
			switch kind(nameNode) {
			case "property_identifier":
				memberName = f.text(nameNode)
			case "string":
				if s := f.literal(nameNode); s != nil {
					memberName = *s
				}
			}
			if memberName == "" {
				continue
			}
			valExpr := f.buildConstExpr(member.ChildByFieldName("value"), nextTrail, depth+1, false)
			if valExpr != nil {
				f.remaining -= 32 + len(memberName)
				fields[memberName] = valExpr
			}
		}
		if len(fields) == 0 {
			return nil
		}
		return &constExpr{kind: constExprObject, fields: fields}
	}
	unwrapped := f.unwrapConstObj(resolved)
	if kind(unwrapped) == "object" {
		if f.mutated[resolved.Id()] || f.mutated[unwrapped.Id()] {
			return nil
		}
		obj := f.objectWithSpreads(unwrapped, func(operand *sitter.Node) fields {
			return f.constSpreadFields(operand, nextTrail, depth+1)
		})
		fields := make(map[string]*constExpr)
		for _, k := range slices.Sorted(maps.Keys(obj.values)) {
			if f.remaining < 0 {
				return nil
			}
			valExpr := f.buildConstExpr(obj.values[k], nextTrail, depth+1, false)
			if valExpr != nil {
				f.remaining -= 32 + len(k)
				fields[k] = valExpr
			}
		}
		if len(fields) == 0 {
			return nil
		}
		return &constExpr{kind: constExprObject, fields: fields}
	}
	switch kind(resolved) {
	case "binary_expression":
		if f.text(resolved.ChildByFieldName("operator")) != "+" {
			return nil
		}
		left := f.buildConstExpr(resolved.ChildByFieldName("left"), nextTrail, depth+1, false)
		if left == nil {
			return nil
		}
		right := f.buildConstExpr(resolved.ChildByFieldName("right"), nextTrail, depth+1, false)
		if right == nil {
			return nil
		}
		parts := flattenConstParts(left, right)
		if len(parts) > 64 {
			return nil
		}
		allConst := true
		total := 0
		for _, part := range parts {
			if part.kind != constExprString {
				allConst = false
				break
			}
			if len(part.str) > maxConstStringBytes-total {
				return nil
			}
			total += len(part.str)
		}
		if allConst {
			var folded strings.Builder
			for _, part := range parts {
				folded.WriteString(part.str)
			}
			value := folded.String()
			f.remaining -= 32 + len(value)
			if f.remaining < 0 {
				return nil
			}
			return &constExpr{kind: constExprString, str: value}
		}
		f.remaining -= 32 + len(parts)*16
		if f.remaining < 0 {
			return nil
		}
		return &constExpr{kind: constExprConcat, parts: parts}
	case "member_expression", "subscript_expression":
		if kind(resolved) == "member_expression" {
			if ref := f.importRefs[resolved.Id()]; ref.file != "" {
				if f.isMutatedImport(ref) {
					return nil
				}
				f.remaining -= 32 + len(ref.name)
				return &constExpr{kind: constExprImport, ref: ref}
			}
		}
		var prop string
		if kind(resolved) == "member_expression" {
			prop = f.text(resolved.ChildByFieldName("property"))
		} else if idx := f.constStringDepth(resolved.ChildByFieldName("index"), nextTrail, depth+1); idx != nil {
			prop = *idx
		}
		if prop == "" {
			return nil
		}
		base := f.buildConstExpr(resolved.ChildByFieldName("object"), nextTrail, depth+1, false)
		if base == nil {
			return nil
		}
		if base.kind == constExprObject {
			return base.fields[prop]
		}
		if !forExport && base.kind != constExprImport && base.kind != constExprMember {
			return nil
		}
		f.remaining -= 32 + len(prop)
		return &constExpr{kind: constExprMember, base: base, member: prop}
	}
	return nil
}

func flattenConstParts(exprs ...*constExpr) []*constExpr {
	var out []*constExpr
	var appendExpr func(*constExpr)
	appendExpr = func(e *constExpr) {
		if e == nil {
			return
		}
		if e.kind == constExprConcat {
			for _, part := range e.parts {
				appendExpr(part)
			}
			return
		}
		if len(out) < 64 {
			out = append(out, e)
		}
	}
	for _, e := range exprs {
		appendExpr(e)
	}
	return out
}

// buildToolNameExpr evaluates tool-name expressions, allowing formal parameter
// logical fallbacks (`name || "default"` / `name ?? "default"`) to fold to the
// static default and to be specialized per literal call site later.
func (f *sourceFile) buildToolNameExpr(n *sitter.Node, trail constTrail, depth int, forExport bool) *constExpr {
	if depth > maxConstDepth || f.remaining < 0 {
		return nil
	}
	resolved, ref, nextTrail := f.resolveConstOrImport(n, trail)
	if ref.file == "" && resolved != nil && kind(resolved) == "binary_expression" {
		if slot, ok := f.fallbackParamSlots[resolved.Id()]; ok {
			op := f.text(resolved.ChildByFieldName("operator"))
			if op == "||" || op == "??" {
				def := f.buildConstExpr(resolved.ChildByFieldName("right"), nextTrail, depth+1, false)
				if def != nil && def.kind != constExprObject && def.kind != constExprFallback && def.kind != constExprUnknown {
					f.remaining -= 32 + len(slot.file)
					if f.remaining < 0 {
						return nil
					}
					return &constExpr{kind: constExprFallback, paramSlot: slot, defaultExpr: def}
				}
			}
		}
	}
	return f.buildConstExpr(n, trail, depth, forExport)
}

func (f *sourceFile) materializeConstExports() {
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node != nil && f.mutated[cand.node.Id()] {
			continue
		}
		var expr *constExpr
		if cand.node != nil {
			expr = f.buildConstExpr(cand.node, constTrail{}, 0, true)
		} else if cand.imported.file != "" && !f.isMutatedImport(cand.imported) {
			expr = &constExpr{kind: constExprImport, ref: cand.imported}
		}
		if expr == nil {
			continue
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		f.constExports[name] = expr
	}
}

func (f *sourceFile) materializeAnnotationExports() {
	if len(f.exportConstCandidates) == 0 {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.exportConstCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportConstCandidates[name]
		if cand.node == nil && cand.imported.file == "" {
			continue
		}
		if cand.node != nil && f.mutated[cand.node.Id()] {
			continue
		}
		if cand.imported.file != "" && f.isMutatedImport(cand.imported) {
			continue
		}
		var summary *annotationSummary
		switch {
		case cand.node != nil:
			if ref, found, invalid := f.annotationImportRef(cand.node); found {
				if invalid {
					continue
				}
				summary = &annotationSummary{ref: ref}
			} else {
				resolved := f.constantValue(cand.node)
				if resolved == nil || kind(resolved) != "object" || f.mutated[resolved.Id()] {
					continue
				}
				obj := f.object(resolved)
				if !hasAnnotationKeys(obj) && (!obj.complete || len(obj.values) != 0) {
					continue
				}
				summary = f.summarizeAnnotations(resolved)
			}
		case cand.imported.file != "":
			summary = &annotationSummary{ref: cand.imported}
		}
		if summary == nil {
			continue
		}
		if f.annotationExports == nil {
			f.annotationExports = make(map[string]*annotationSummary)
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		f.annotationExports[name] = summary
	}
}

func (m *moduleSummary) resolveAnnotationSummary(index moduleIndex, ann *annotationSummary, stack []importRef, depth int) (*annotationSummary, bool) {
	if ann == nil {
		return nil, false
	}
	if ann.ref.file == "" {
		return ann, true
	}
	if depth > maxPropDepth || m.remaining < 0 {
		return nil, false
	}
	m.remaining -= 16
	if m.remaining < 0 || slices.Contains(stack, ann.ref) {
		return nil, false
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ann.ref
	mod := index[ann.ref.file]
	if mod == nil {
		return nil, false
	}
	if exp := mod.annotationExports[ann.ref.name]; exp != nil {
		if exp.ref.file != "" {
			return m.resolveAnnotationSummary(index, exp, next, depth+1)
		}
		return exp, true
	}
	if ann.ref.name == "default" || ann.ref.name == "" {
		return nil, false
	}
	var found *annotationSummary
	for _, star := range mod.stars {
		res, ok := m.resolveAnnotationSummary(index, &annotationSummary{ref: importRef{file: star, name: ann.ref.name}}, next, depth+1)
		if m.remaining < 0 {
			return nil, false
		}
		if ok && res != nil {
			if found != nil && found != res {
				return nil, false
			}
			found = res
		}
	}
	return found, found != nil
}

func (m *moduleSummary) markAnnotationsOpaque(tool *model.ToolFact) {
	tool.AnnotationTitleOpaque = true
	for _, field := range []string{"annotation:title", "annotation:readOnlyHint", "annotation:destructiveHint", "annotation:openWorldHint"} {
		m.remaining -= 64 + len(tool.ToolID) + len(field)
		m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
			ToolID: tool.ToolID, Field: field,
		})
	}
}

func (m *moduleSummary) applyAnnotationSummary(index moduleIndex, tool *model.ToolFact, ann *annotationSummary) {
	resolved, ok := m.resolveAnnotationSummary(index, ann, nil, 0)
	if !ok || resolved == nil {
		m.markAnnotationsOpaque(tool)
		return
	}
	tool.Annotations = resolved.annotations
	tool.AnnotationTitleOpaque = resolved.titleOpaque
	if resolved.titleExpr != nil {
		tool.AnnotationTitleOpaque = true
		if s := m.evalConstString(index, resolved.titleExpr); s != nil {
			tool.Annotations.Title = s
			tool.AnnotationTitleOpaque = false
		} else {
			m.remaining -= 64 + len(tool.ToolID) + len("annotation:title")
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: tool.ToolID, Field: "annotation:title",
			})
		}
	}
	for _, field := range resolved.unresolved {
		m.remaining -= 64 + len(tool.ToolID) + len(field)
		m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
			ToolID: tool.ToolID, Field: field,
		})
	}
}

func (m *moduleSummary) evalConstExpr(index moduleIndex, expr *constExpr, stack []importRef, depth int) (*constExpr, bool) {
	m.remaining -= 16
	if m.remaining < 0 || depth > 16 || expr == nil {
		return nil, false
	}
	switch expr.kind {
	case constExprString, constExprObject:
		return expr, true
	case constExprTemplate, constExprConcat:
		var out strings.Builder
		for _, part := range expr.parts {
			if m.remaining < 0 {
				return nil, false
			}
			res, ok := m.evalConstExpr(index, part, stack, depth+1)
			if !ok || res == nil || res.kind != constExprString {
				return nil, false
			}
			if out.Len() > maxConstStringBytes-len(res.str) {
				return nil, false
			}
			out.WriteString(res.str)
			m.remaining -= len(res.str)
			if m.remaining < 0 {
				return nil, false
			}
		}
		value := out.String()
		m.remaining -= 16 + len(value)
		if m.remaining < 0 {
			return nil, false
		}
		return &constExpr{kind: constExprString, str: value}, true
	case constExprFallback:
		return m.evalConstExpr(index, expr.defaultExpr, stack, depth+1)
	case constExprImport:
		mod := index[expr.ref.file]
		if mod == nil || len(stack) >= 5 {
			return nil, false
		}
		if slices.Contains(stack, expr.ref) {
			return nil, false
		}
		stack = append(stack, expr.ref)
		if target, ok := mod.constExports[expr.ref.name]; ok {
			return m.evalConstExpr(index, target, stack, depth+1)
		}
		if expr.ref.name == "default" || expr.ref.name == "" {
			return nil, false
		}
		var found *constExpr
		for _, file := range mod.stars {
			res, ok := m.evalConstExpr(index, &constExpr{kind: constExprImport, ref: importRef{file: file, name: expr.ref.name}}, stack, depth+1)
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
	case constExprMember:
		base, ok := m.evalConstExpr(index, expr.base, stack, depth+1)
		if !ok || base == nil || base.kind != constExprObject {
			return nil, false
		}
		member := base.fields[expr.member]
		if member == nil {
			return nil, false
		}
		return m.evalConstExpr(index, member, stack, depth+1)
	default:
		return nil, false
	}
}

func (m *moduleSummary) evalConstString(index moduleIndex, expr *constExpr) *string {
	res, ok := m.evalConstExpr(index, expr, nil, 0)
	if !ok || res == nil || res.kind != constExprString || len(res.str) > maxConstStringBytes {
		return nil
	}
	m.remaining -= len(res.str)
	if m.remaining < 0 {
		return nil
	}
	s := res.str
	return &s
}

func (f *sourceFile) storeServerExport(name string, b binding) {
	if b.mutable {
		return
	}
	var exp serverExport
	switch {
	case b.classID != 0:
		exp.classID = b.classID
		exp.ctorFnID = f.classCtors[b.classID]
	case b.handler != nil:
		exp.fnID = f.fnID(b.handler)
	case b.origin.kind != originNone:
		exp.origin = b.origin
	case b.role == server || b.role == lowServer || b.role == fastServer:
		exp.origin = serverOrigin{kind: originConcrete, role: b.role, instance: b.instance}
	case b.ref.file != "":
		exp.imported = b.ref
	default:
		return
	}
	f.remaining -= 48 + len(name)
	if f.remaining >= 0 {
		f.serverExports[name] = exp
	}
}

func (f *sourceFile) observeServerCall(call *sitter.Node, env *scope, owner *sitter.Node) {
	if call == nil || f.remaining < 0 {
		return
	}
	isNew := call.Kind() == "new_expression"
	var callee *sitter.Node
	if isNew {
		callee = call.ChildByFieldName("constructor")
	} else {
		callee = call.ChildByFieldName("function")
	}
	callee = unwrapExpr(callee)
	target := f.reference(callee, env)
	var edge serverCallEdge
	edge.isNew = isNew
	if !isNew && target.origin.kind == originFactoryCall {
		edge.resultCall = true
		edge.localFnID = target.origin.localFnID
		edge.imported = target.origin.ref
		if edge.localFnID == 0 && edge.imported.file == "" {
			return
		}
	} else {
		switch {
		case isNew && target.classID != 0:
			edge.localClsID = target.classID
			edge.localFnID = f.classCtors[target.classID]
		case !isNew && target.handler != nil:
			edge.localFnID = f.fnID(target.handler)
		case !isNew && isFunction(target.constant) && owner != nil && owner.EndByte() <= target.constant.StartByte():
			edge.localFnID = f.fnID(target.constant)
		case target.ref.file != "":
			edge.imported = target.ref
		default:
			return
		}
	}
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	pos := 0
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			edge.argSpread = true
			break
		}
		ab := f.value(arg, env)
		if ab.origin.kind != originNone {
			edge.args = append(edge.args, callArgOrigin{paramIdx: pos, origin: ab.origin})
		}
		if len(ab.objOriginProps) > 0 {
			for _, prop := range slices.Sorted(maps.Keys(ab.objOriginProps)) {
				edge.args = append(edge.args, callArgOrigin{paramIdx: pos, prop: prop, origin: ab.objOriginProps[prop]})
			}
		}
		if len(edge.stringArgs) < 32 {
			if lit := f.constString(arg); lit != nil {
				edge.stringArgs = append(edge.stringArgs, callArgString{paramIdx: pos, value: *lit})
			}
		}
		pos++
	}
	edge.argCount = pos
	if len(edge.args) == 0 {
		if len(edge.stringArgs) == 0 && edge.argCount == 0 && !edge.argSpread {
			return
		}
		if len(f.serverCallEdges) >= 4096 {
			return
		}
		f.remaining -= 8 + len(edge.stringArgs)*8
	} else {
		f.remaining -= 32 + len(edge.args)*24
	}
	if f.remaining >= 0 {
		f.serverCallEdges = append(f.serverCallEdges, edge)
	}
}

func (f *sourceFile) extractDeferred(reg registration, regOrder int) {
	staged := f.runStaged(func() {
		if reg.hasResourceList && reg.expectedRole == lowServer {
			f.resourceLists[reg.instance] = true
		}
		if reg.hasPromptList && reg.expectedRole == lowServer {
			f.promptLists[reg.instance] = true
		}
		regCopy := reg
		regCopy.deferred = false
		regCopy.gap = reg.deferredGap
		f.extractRegistration(regCopy)
	})
	f.remaining -= 64
	if f.remaining < 0 {
		return
	}
	f.deferredRegs = append(f.deferredRegs, deferredRegistration{
		regOrder:        regOrder,
		origin:          reg.origin,
		expectedRole:    reg.expectedRole,
		fallbackGap:     reg.fallbackGap,
		fallbackRes:     resourceMethod(reg.method) || resourceRequest(reg.request),
		fallbackResList: resourceRequest(reg.request),
		isReadResource:  reg.isReadResource,
		site:            *f.location(reg.call),
		staged:          staged,
	})
}

type propResolvedServer struct {
	role     role
	instance serverInstanceKey
	depth    int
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

type propQueueItem struct {
	isField bool
	param   propParamSlot
	field   propFieldSlot
	val     propResolvedServer
}

func resolveTypeExport(index moduleIndex, ref importRef, budget *int) role {
	return resolveTypeExportStack(index, ref, nil, budget)
}

func resolveTypeExportStack(index moduleIndex, ref importRef, stack []importRef, budget *int) role {
	*budget -= 16
	if *budget < 0 {
		return unknown
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= maxPropDepth+1 || slices.Contains(stack, ref) {
		return unknown
	}
	if mr, ok := mod.vendoredSDKClasses[ref.name]; ok {
		if ctor := vendoredCtorFromModuleRole(mr); ctor != unknown {
			return ctor
		}
	}
	if cls, ok := mod.classExports[ref.name]; ok && cls.local != nil && cls.local.name != "" {
		if mr, ok := mod.vendoredSDKClasses[cls.local.name]; ok {
			if ctor := vendoredCtorFromModuleRole(mr); ctor != unknown {
				return ctor
			}
		}
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ref
	if exp, ok := mod.typeExports[ref.name]; ok {
		if exp.ctor != unknown {
			return exp.ctor
		}
		if exp.imported.file != "" {
			return resolveTypeExportStack(index, exp.imported, next, budget)
		}
		return unknown
	}
	if ref.name == "default" || ref.name == "" {
		return unknown
	}
	var found role
	checkStar := func(star string) bool {
		r := resolveTypeExportStack(index, importRef{file: star, name: ref.name}, next, budget)
		if *budget < 0 {
			found = unknown
			return false
		}
		if r != unknown {
			if found != unknown {
				found = unknown
				return false
			}
			found = r
		}
		return true
	}
	for _, star := range mod.stars {
		if !checkStar(star) {
			return unknown
		}
	}
	for _, star := range mod.typeStars {
		if slices.Contains(mod.stars, star) {
			continue
		}
		if !checkStar(star) {
			return unknown
		}
	}
	return found
}

func vendoredCtorFromModuleRole(r role) role {
	switch r {
	case sdkModule:
		return constructor
	case lowModule:
		return lowConstructor
	default:
		return unknown
	}
}

func vendoredServerFromModuleRole(r role) role {
	switch r {
	case sdkModule:
		return server
	case lowModule:
		return lowServer
	default:
		return unknown
	}
}

func cmpImportRef(a, b importRef) int {
	if a.file != b.file {
		return cmp.Compare(a.file, b.file)
	}
	return cmp.Compare(a.name, b.name)
}

// resolveVendoredClassRole follows bounded cross-file re-export chains to a
// snapshot-internal class recognized as a vendored MCP SDK implementation.
func resolveVendoredClassRole(index moduleIndex, ref importRef, stack []importRef, depth int, budget *int) role {
	if depth > maxPropDepth || ref.file == "" || ref.name == "" || ref.name == "*" || budget == nil {
		return unknown
	}
	*budget -= 16
	if *budget < 0 {
		return unknown
	}
	mod := index[ref.file]
	if mod == nil || slices.Contains(stack, ref) {
		return unknown
	}
	if mr, ok := mod.vendoredSDKClasses[ref.name]; ok && mr != unknown {
		return mr
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ref
	if cls, ok := mod.classExports[ref.name]; ok {
		if cls.local != nil && cls.local.name != "" {
			if mr, ok := mod.vendoredSDKClasses[cls.local.name]; ok && mr != unknown {
				return mr
			}
		}
		if cls.imported.file != "" {
			return resolveVendoredClassRole(index, cls.imported, next, depth+1, budget)
		}
		return unknown
	}
	if exp, ok := mod.typeExports[ref.name]; ok && exp.imported.file != "" {
		return resolveVendoredClassRole(index, exp.imported, next, depth+1, budget)
	}
	if ref.name == "default" || ref.name == "" {
		return unknown
	}
	var found role
	checkStar := func(star string) bool {
		r := resolveVendoredClassRole(index, importRef{file: star, name: ref.name}, next, depth+1, budget)
		if *budget < 0 {
			found = unknown
			return false
		}
		if r != unknown {
			if found != unknown && found != r {
				found = unknown
				return false
			}
			found = r
		}
		return true
	}
	for _, star := range mod.stars {
		if !checkStar(star) {
			return unknown
		}
	}
	for _, star := range mod.typeStars {
		if slices.Contains(mod.stars, star) {
			continue
		}
		if !checkStar(star) {
			return unknown
		}
	}
	return found
}

func (m *moduleSummary) noteVendoredClassUse(ref importRef) {
	if ref.file == "" || ref.name == "" || ref.name == "*" {
		return
	}
	if m.vendoredClassUses == nil {
		m.vendoredClassUses = make(map[importRef]bool)
	}
	if len(m.vendoredClassUses) >= 256 {
		return
	}
	m.vendoredClassUses[ref] = true
}

func hasVendoredSDKUsage(files []string, index moduleIndex) bool {
	for _, file := range files {
		mod := index[file]
		if mod == nil || mod.remaining < 0 {
			continue
		}
		if mod.usesVendoredSDKClass(index) {
			return true
		}
	}
	return false
}

func (m *moduleSummary) usesVendoredSDKClass(index moduleIndex) bool {
	check := func(ref importRef) bool {
		if ref.file == "" || ref.name == "" || ref.name == "*" {
			return false
		}
		return resolveVendoredClassRole(index, ref, nil, 0, &m.remaining) != unknown
	}
	for _, ref := range slices.SortedFunc(maps.Keys(m.vendoredClassUses), cmpImportRef) {
		if m.remaining < 0 {
			return false
		}
		if check(ref) {
			return true
		}
	}
	for _, ref := range m.typedParamTypeRefs {
		if m.remaining < 0 {
			return false
		}
		if check(ref.ref) {
			return true
		}
	}
	for _, ref := range m.typedFieldTypeRefs {
		if m.remaining < 0 {
			return false
		}
		if check(ref.ref) {
			return true
		}
	}
	for _, fnID := range slices.Sorted(maps.Keys(m.fnDeclaredTypeRefs)) {
		if m.remaining < 0 {
			return false
		}
		if check(m.fnDeclaredTypeRefs[fnID]) {
			return true
		}
	}
	return false
}

func resolveServerExport(index moduleIndex, ref importRef, budget *int) (*moduleSummary, serverExport) {
	mod, exp, _ := resolveServerExportStack(index, ref, nil, budget)
	return mod, exp
}

func resolveServerExportStack(index moduleIndex, ref importRef, stack []importRef, budget *int) (*moduleSummary, serverExport, []importRef) {
	*budget -= 16
	if *budget < 0 {
		return nil, serverExport{}, nil
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= maxPropDepth+1 || slices.Contains(stack, ref) {
		return nil, serverExport{}, nil
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ref
	if exp, ok := mod.serverExports[ref.name]; ok {
		if exp.imported.file != "" {
			return resolveServerExportStack(index, exp.imported, next, budget)
		}
		return mod, exp, next
	}
	if ref.name == "default" || ref.name == "" {
		return nil, serverExport{}, nil
	}
	var foundMod *moduleSummary
	var foundExp serverExport
	var foundStack []importRef
	for _, star := range mod.stars {
		sm, se, ss := resolveServerExportStack(index, importRef{file: star, name: ref.name}, next, budget)
		if *budget < 0 {
			return nil, serverExport{}, nil
		}
		if sm != nil {
			if foundMod != nil {
				return nil, serverExport{}, nil
			}
			foundMod, foundExp, foundStack = sm, se, ss
		}
	}
	return foundMod, foundExp, foundStack
}

func resolveFactoryRole(index moduleIndex, file string, fnID uint64, seen []propParamSlot, depth int, budget *int) role {
	if depth > maxPropDepth {
		return unknown
	}
	*budget -= 16
	if *budget < 0 {
		return unknown
	}
	mod := index[file]
	if mod == nil {
		return unknown
	}
	key := propParamSlot{file: file, fnID: fnID}
	if slices.Contains(seen, key) {
		return unknown
	}
	seen = append(seen, key)
	if r, ok := mod.fnDeclaredRoles[fnID]; ok && r != unknown {
		return r
	}
	ret, ok := mod.fnReturnOrigins[fnID]
	if !ok {
		return unknown
	}
	switch ret.kind {
	case originConcrete:
		return ret.role
	case originFactoryCall:
		if ret.localFnID != 0 {
			return resolveFactoryRole(index, file, ret.localFnID, seen, depth+1, budget)
		}
		if ret.ref.file != "" {
			tmod, exp := resolveServerExport(index, ret.ref, budget)
			if tmod != nil && exp.fnID != 0 {
				return resolveFactoryRole(index, tmod.path, exp.fnID, seen, depth+1, budget)
			}
		}
	case originImport:
		if mr := resolveVendoredClassRole(index, ret.ref, nil, 0, budget); mr != unknown {
			if r := vendoredServerFromModuleRole(mr); r != unknown {
				return r
			}
		}
		tmod, exp := resolveServerExport(index, ret.ref, budget)
		if tmod != nil {
			switch exp.origin.kind {
			case originConcrete:
				return exp.origin.role
			case originImport:
				if mr := resolveVendoredClassRole(index, exp.origin.ref, nil, 0, budget); mr != unknown {
					if r := vendoredServerFromModuleRole(mr); r != unknown {
						return r
					}
				}
			case originFactoryCall:
				if exp.origin.localFnID != 0 {
					return resolveFactoryRole(index, tmod.path, exp.origin.localFnID, seen, depth+1, budget)
				}
				if exp.origin.ref.file != "" {
					rmod, rexp := resolveServerExport(index, exp.origin.ref, budget)
					if rmod != nil && rexp.fnID != 0 {
						return resolveFactoryRole(index, rmod.path, rexp.fnID, seen, depth+1, budget)
					}
				}
			}
		}
	}
	return unknown
}

func collectConstFallbackSlots(exprs map[int]*constExpr) map[propParamSlot]*constExpr {
	out := make(map[propParamSlot]*constExpr)
	for _, idx := range slices.Sorted(maps.Keys(exprs)) {
		collectConstFallbackSlotsIn(exprs[idx], out, 0)
	}
	return out
}

func collectConstFallbackSlotsIn(expr *constExpr, out map[propParamSlot]*constExpr, depth int) {
	if expr == nil || depth > maxConstDepth || len(out) >= 16 {
		return
	}
	switch expr.kind {
	case constExprFallback:
		if _, exists := out[expr.paramSlot]; !exists && expr.defaultExpr != nil {
			out[expr.paramSlot] = expr.defaultExpr
		}
	case constExprConcat, constExprTemplate:
		for _, part := range expr.parts {
			collectConstFallbackSlotsIn(part, out, depth+1)
		}
	case constExprMember:
		collectConstFallbackSlotsIn(expr.base, out, depth+1)
	case constExprObject:
		for _, k := range slices.Sorted(maps.Keys(expr.fields)) {
			collectConstFallbackSlotsIn(expr.fields[k], out, depth+1)
		}
	}
}

func buildFallbackVariants(mod *moduleSummary, index moduleIndex, slots map[propParamSlot]*constExpr, callSites map[callTargetKey][]callSiteLiteralInfo) []map[propParamSlot]fallbackValue {
	slotKeys := slices.SortedFunc(maps.Keys(slots), func(a, b propParamSlot) int {
		if c := cmp.Compare(a.file, b.file); c != 0 {
			return c
		}
		if c := cmp.Compare(a.fnID, b.fnID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.paramIdx, b.paramIdx); c != 0 {
			return c
		}
		return cmp.Compare(a.prop, b.prop)
	})
	slotValues := make(map[propParamSlot][]fallbackValue, len(slotKeys))
	for _, slot := range slotKeys {
		defaultVal := fallbackValue{unknown: true}
		if s := mod.evalConstString(index, slots[slot]); s != nil {
			defaultVal = fallbackValue{literal: *s}
		}
		seen := make(map[fallbackValue]bool)
		var values []fallbackValue
		addValue := func(v fallbackValue) {
			if seen[v] || len(values) >= 32 {
				return
			}
			seen[v] = true
			values = append(values, v)
		}
		sites := callSites[callTargetKey{file: slot.file, fnID: slot.fnID}]
		if len(sites) == 0 {
			addValue(defaultVal)
		} else {
			for _, site := range sites {
				if slot.paramIdx < site.argCount {
					if lit, ok := site.lits[slot.paramIdx]; ok {
						addValue(fallbackValue{literal: lit})
					} else {
						addValue(fallbackValue{unknown: true})
					}
					continue
				}
				if site.argSpread {
					addValue(fallbackValue{unknown: true})
				} else {
					addValue(defaultVal)
				}
			}
		}
		slices.SortStableFunc(values, func(a, b fallbackValue) int {
			if a.unknown != b.unknown {
				if a.unknown {
					return 1
				}
				return -1
			}
			return cmp.Compare(a.literal, b.literal)
		})
		slotValues[slot] = values
	}
	variants := []map[propParamSlot]fallbackValue{{}}
	for _, slot := range slotKeys {
		values := slotValues[slot]
		if len(values) == 0 {
			return nil
		}
		var next []map[propParamSlot]fallbackValue
		for _, variant := range variants {
			for _, v := range values {
				if len(next) >= 32 {
					break
				}
				clone := maps.Clone(variant)
				if clone == nil {
					clone = make(map[propParamSlot]fallbackValue)
				}
				clone[slot] = v
				next = append(next, clone)
			}
		}
		variants = next
	}
	return variants
}

func substituteFallbackExpr(expr *constExpr, replacements map[propParamSlot]fallbackValue, depth int) *constExpr {
	if expr == nil || depth > maxConstDepth*2 {
		return expr
	}
	switch expr.kind {
	case constExprFallback:
		val, ok := replacements[expr.paramSlot]
		if !ok {
			return expr
		}
		if val.unknown {
			return &constExpr{kind: constExprUnknown}
		}
		return &constExpr{kind: constExprString, str: val.literal}
	case constExprConcat, constExprTemplate:
		clone := *expr
		clone.parts = make([]*constExpr, len(expr.parts))
		for i, part := range expr.parts {
			clone.parts[i] = substituteFallbackExpr(part, replacements, depth+1)
		}
		return &clone
	case constExprMember:
		clone := *expr
		clone.base = substituteFallbackExpr(expr.base, replacements, depth+1)
		return &clone
	case constExprObject:
		clone := *expr
		clone.fields = make(map[string]*constExpr, len(expr.fields))
		for k, v := range expr.fields {
			clone.fields[k] = substituteFallbackExpr(v, replacements, depth+1)
		}
		return &clone
	default:
		return expr
	}
}

func stagedWithFallbackVariant(st stagedModule, replacements map[propParamSlot]fallbackValue) stagedModule {
	if len(replacements) == 0 || len(st.pendingToolNames) == 0 {
		return st
	}
	clone := st
	clone.pendingToolNames = make(map[int]*constExpr, len(st.pendingToolNames))
	for idx, expr := range st.pendingToolNames {
		clone.pendingToolNames[idx] = substituteFallbackExpr(expr, replacements, 0)
	}
	return clone
}

func propagateServers(ctx context.Context, files []string, index moduleIndex) {
	paramBindings := make(map[propParamSlot][]propResolvedServer)
	fieldBindings := make(map[propFieldSlot][]propResolvedServer)
	type seenKey struct {
		isField bool
		param   propParamSlot
		field   propFieldSlot
		role    role
		inst    serverInstanceKey
	}
	seen := make(map[seenKey]int)
	var queue []propQueueItem

	enqueueParam := func(slot propParamSlot, val propResolvedServer) {
		if val.role == unknown || val.depth > maxPropDepth {
			return
		}
		k := seenKey{param: slot, role: val.role, inst: val.instance}
		if prevDepth, ok := seen[k]; ok {
			if val.depth >= prevDepth {
				return
			}
		}
		if len(paramBindings[slot]) >= 32 {
			return
		}
		seen[k] = val.depth
		paramBindings[slot] = append(paramBindings[slot], val)
		queue = append(queue, propQueueItem{param: slot, val: val})
	}
	enqueueField := func(slot propFieldSlot, val propResolvedServer) {
		if val.role == unknown || val.depth > maxPropDepth {
			return
		}
		k := seenKey{isField: true, field: slot, role: val.role, inst: val.instance}
		if prevDepth, ok := seen[k]; ok {
			if val.depth >= prevDepth {
				return
			}
		}
		if len(fieldBindings[slot]) >= 32 {
			return
		}
		seen[k] = val.depth
		fieldBindings[slot] = append(fieldBindings[slot], val)
		queue = append(queue, propQueueItem{isField: true, field: slot, val: val})
	}

	var resolveStaticOrigin func(mod *moduleSummary, origin serverOrigin, seen []importRef, depth int, budget *int) []propResolvedServer
	resolveStaticOrigin = func(mod *moduleSummary, origin serverOrigin, seen []importRef, depth int, budget *int) []propResolvedServer {
		if depth > maxPropDepth || mod == nil || *budget < 0 {
			return nil
		}
		applyUnwrap := func(r role, inst serverInstanceKey) (role, serverInstanceKey, bool) {
			if origin.unwrapLow {
				if r == server {
					return lowServer, inst, true
				}
				return unknown, serverInstanceKey{}, false
			}
			return r, inst, r != unknown
		}
		switch origin.kind {
		case originConcrete:
			r, inst, ok := applyUnwrap(origin.role, origin.instance)
			if ok {
				return []propResolvedServer{{role: r, instance: inst, depth: 0}}
			}
		case originImport:
			if mr := resolveVendoredClassRole(index, origin.ref, nil, 0, budget); mr != unknown {
				if r, inst, ok := applyUnwrap(vendoredServerFromModuleRole(mr), origin.instance); ok {
					return []propResolvedServer{{role: r, instance: inst, depth: 0}}
				}
			}
			tmod, exp, nextSeen := resolveServerExportStack(index, origin.ref, seen, budget)
			if tmod != nil && exp.origin.kind != originNone {
				nested := resolveStaticOrigin(tmod, exp.origin, nextSeen, depth+1, budget)
				var out []propResolvedServer
				for _, v := range nested {
					if r, inst, ok := applyUnwrap(v.role, v.instance); ok {
						out = append(out, propResolvedServer{role: r, instance: inst, depth: 0})
					}
				}
				return out
			}
		case originFactoryCall:
			var r role
			if origin.localFnID != 0 {
				r = resolveFactoryRole(index, mod.path, origin.localFnID, nil, 0, budget)
			} else if origin.ref.file != "" {
				tmod, exp := resolveServerExport(index, origin.ref, budget)
				if tmod != nil && exp.fnID != 0 {
					r = resolveFactoryRole(index, tmod.path, exp.fnID, nil, 0, budget)
				}
			}
			r, inst, ok := applyUnwrap(r, origin.instance)
			if ok {
				return []propResolvedServer{{role: r, instance: inst, depth: 0}}
			}
		}
		return nil
	}

	resolveCallTarget := func(mod *moduleSummary, edge serverCallEdge) (string, uint64) {
		targetFile, targetFnID := mod.path, edge.localFnID
		if targetFnID == 0 && edge.localClsID != 0 {
			targetFnID = mod.classCtors[edge.localClsID]
		}
		if edge.imported.file != "" {
			tmod, exp, seen := resolveServerExportStack(index, edge.imported, nil, &mod.remaining)
			if tmod == nil {
				return "", 0
			}
			targetFile = tmod.path
			if edge.isNew {
				targetFnID = exp.ctorFnID
			} else {
				targetFnID = exp.fnID
			}
			// Follow re-exported functions whose export record carries an
			// imported origin rather than a direct local function ID.
			for depth := 0; targetFnID == 0 && !edge.isNew && depth < maxPropDepth && exp.origin.kind != originNone; depth++ {
				switch exp.origin.kind {
				case originImport:
					tmod, exp, seen = resolveServerExportStack(index, exp.origin.ref, seen, &mod.remaining)
					if tmod == nil {
						return "", 0
					}
					targetFile = tmod.path
					targetFnID = exp.fnID
				case originFactoryCall:
					if exp.origin.localFnID != 0 {
						return targetFile, exp.origin.localFnID
					}
					if exp.origin.ref.file != "" {
						tmod, exp, seen = resolveServerExportStack(index, exp.origin.ref, seen, &mod.remaining)
						if tmod == nil {
							return "", 0
						}
						targetFile = tmod.path
						targetFnID = exp.fnID
						continue
					}
					return "", 0
				default:
					return targetFile, targetFnID
				}
			}
		}
		if edge.resultCall {
			if targetFnID == 0 {
				return "", 0
			}
			targetMod := index[targetFile]
			if targetMod == nil {
				return "", 0
			}
			closureID := targetMod.fnReturnedClosures[targetFnID]
			if closureID == 0 || targetMod.fnClosureConflict[targetFnID] {
				return "", 0
			}
			return targetFile, closureID
		}
		return targetFile, targetFnID
	}

	for _, file := range files {
		mod := index[file]
		if mod == nil || len(mod.fnDeclaredTypeRefs) == 0 {
			continue
		}
		for _, fnID := range slices.Sorted(maps.Keys(mod.fnDeclaredTypeRefs)) {
			if mod.remaining < 0 {
				break
			}
			if _, exists := mod.fnDeclaredRoles[fnID]; exists {
				continue
			}
			if r := roleFromCtor(resolveTypeExport(index, mod.fnDeclaredTypeRefs[fnID], &mod.remaining)); r != unknown {
				mod.fnDeclaredRoles[fnID] = r
			}
		}
	}

	callSites := make(map[callTargetKey][]callSiteLiteralInfo)
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		for _, fe := range mod.fieldAssignEdges {
			for _, v := range resolveStaticOrigin(mod, fe.origin, nil, 0, &mod.remaining) {
				enqueueField(propFieldSlot{file: file, classID: fe.classID, field: fe.field}, v)
			}
		}
		for _, ce := range mod.serverCallEdges {
			targetFile, targetFnID := resolveCallTarget(mod, ce)
			if targetFnID == 0 {
				continue
			}
			key := callTargetKey{file: targetFile, fnID: targetFnID}
			if len(callSites[key]) < 64 {
				lits := make(map[int]string, len(ce.stringArgs))
				for _, sa := range ce.stringArgs {
					lits[sa.paramIdx] = sa.value
				}
				mod.remaining -= 16 + len(ce.stringArgs)*16
				callSites[key] = append(callSites[key], callSiteLiteralInfo{
					argCount: ce.argCount, argSpread: ce.argSpread, lits: lits,
				})
			}
			for _, arg := range ce.args {
				for _, v := range resolveStaticOrigin(mod, arg.origin, nil, 0, &mod.remaining) {
					enqueueParam(propParamSlot{file: targetFile, fnID: targetFnID, paramIdx: arg.paramIdx, prop: arg.prop}, propResolvedServer{
						role:     v.role,
						instance: v.instance,
						depth:    1,
					})
				}
			}
		}
	}

	// Build reverse indexes for BFS expansion.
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
		mod := index[file]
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

	head := 0
	drainBFS := func() {
		for ; head < len(queue); head++ {
			if ctx.Err() != nil {
				return
			}
			item := queue[head]
			if !item.isField {
				// Also satisfy options-object reads or .server unwrap if applicable:
				for _, fe := range paramToFields[item.param] {
					mod := index[fe.file]
					if mod == nil || mod.remaining < 0 {
						continue
					}
					r, inst := item.val.role, item.val.instance
					if fe.edge.origin.unwrapLow {
						if r != server {
							continue
						}
						r = lowServer
					}
					enqueueField(propFieldSlot{file: fe.file, classID: fe.edge.classID, field: fe.edge.field}, propResolvedServer{
						role: r, instance: inst, depth: item.val.depth,
					})
				}
				// If item.param.prop == "" and val.role == server, check prop == "server" fields/calls too.
				var slotsToCheck []propParamSlot
				slotsToCheck = append(slotsToCheck, item.param)
				if item.param.prop == "" && item.val.role == server {
					slotsToCheck = append(slotsToCheck, propParamSlot{file: item.param.file, fnID: item.param.fnID, paramIdx: item.param.paramIdx, prop: "server"})
				}
				for _, checkSlot := range slotsToCheck {
					isLowUnwrap := checkSlot.prop == "server" && item.param.prop == ""
					for _, fe := range paramToFields[checkSlot] {
						if isLowUnwrap {
							enqueueField(propFieldSlot{file: fe.file, classID: fe.edge.classID, field: fe.edge.field}, propResolvedServer{
								role: lowServer, instance: item.val.instance, depth: item.val.depth,
							})
						}
					}
					for _, entry := range paramToCalls[checkSlot] {
						mod := index[entry.file]
						if mod == nil || mod.remaining < 0 {
							continue
						}
						mod.remaining -= 16
						targetFile, targetFnID := resolveCallTarget(mod, entry.edge)
						if targetFnID == 0 {
							continue
						}
						r, inst := item.val.role, item.val.instance
						if isLowUnwrap || entry.arg.origin.unwrapLow {
							if r != server {
								continue
							}
							r = lowServer
						}
						enqueueParam(propParamSlot{file: targetFile, fnID: targetFnID, paramIdx: entry.arg.paramIdx, prop: entry.arg.prop}, propResolvedServer{
							role:     r,
							instance: inst,
							depth:    item.val.depth + 1,
						})
					}
				}
			} else {
				for _, entry := range fieldToCalls[item.field] {
					mod := index[entry.file]
					if mod == nil || mod.remaining < 0 {
						continue
					}
					mod.remaining -= 16
					targetFile, targetFnID := resolveCallTarget(mod, entry.edge)
					if targetFnID == 0 {
						continue
					}
					r, inst := item.val.role, item.val.instance
					if entry.arg.origin.unwrapLow {
						if r != server {
							continue
						}
						r = lowServer
					}
					enqueueParam(propParamSlot{file: targetFile, fnID: targetFnID, paramIdx: entry.arg.paramIdx, prop: entry.arg.prop}, propResolvedServer{
						role:     r,
						instance: inst,
						depth:    item.val.depth + 1,
					})
				}
			}
		}
	}
	drainBFS()
	if ctx.Err() != nil {
		return
	}

	hasRoleBinding := func(vals []propResolvedServer, r role) bool {
		for _, v := range vals {
			if v.role == r {
				return true
			}
		}
		return false
	}
	for _, file := range files {
		mod := index[file]
		if mod == nil || mod.remaining < 0 {
			continue
		}
		for _, ref := range mod.typedParamTypeRefs {
			if mod.remaining < 0 {
				break
			}
			r := roleFromCtor(resolveTypeExport(index, ref.ref, &mod.remaining))
			if r == unknown || hasRoleBinding(paramBindings[ref.slot], r) {
				continue
			}
			enqueueParam(ref.slot, propResolvedServer{role: r, instance: ref.instance, depth: 0})
		}
		for _, ref := range mod.typedFieldTypeRefs {
			if mod.remaining < 0 {
				break
			}
			r := roleFromCtor(resolveTypeExport(index, ref.ref, &mod.remaining))
			if r == unknown || hasRoleBinding(fieldBindings[ref.slot], r) {
				continue
			}
			enqueueField(ref.slot, propResolvedServer{role: r, instance: ref.instance, depth: 0})
		}
	}
	drainBFS()
	if ctx.Err() != nil {
		return
	}

	resolveOriginBindings := func(mod *moduleSummary, origin serverOrigin, budget *int) []propResolvedServer {
		if mod == nil {
			return nil
		}
		if res := resolveStaticOrigin(mod, origin, nil, 0, budget); len(res) > 0 {
			return res
		}
		var out []propResolvedServer
		switch origin.kind {
		case originParam:
			out = paramBindings[propParamSlot{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx}]
		case originParamProp:
			out = append(out, paramBindings[propParamSlot{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx, prop: origin.prop}]...)
			if origin.prop == "server" {
				for _, v := range paramBindings[propParamSlot{file: mod.path, fnID: origin.fnID, paramIdx: origin.paramIdx}] {
					if v.role == server {
						out = append(out, propResolvedServer{role: lowServer, instance: v.instance, depth: v.depth})
					}
				}
			}
		case originClassField:
			out = fieldBindings[propFieldSlot{file: mod.path, classID: origin.classID, field: origin.field}]
		}
		if !origin.unwrapLow {
			return out
		}
		var unwrapped []propResolvedServer
		for _, v := range out {
			if v.role == server {
				unwrapped = append(unwrapped, propResolvedServer{role: lowServer, instance: v.instance, depth: v.depth})
			}
		}
		return unwrapped
	}

	// Materialize deferred registrations and update typed parameter aliases.
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		// Remap typed parameter Server instances if a single concrete instance reaches that param.
		for _, paramInst := range slices.SortedFunc(maps.Keys(mod.typedParamSlots), cmpInstanceKey) {
			slot := mod.typedParamSlots[paramInst]
			vals := paramBindings[slot]
			var unique serverInstanceKey
			ambig := false
			for _, v := range vals {
				if v.role != lowServer {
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

		addedFallbackGap := false
		for _, def := range mod.deferredRegs {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			originMod := mod
			if def.originFile != "" {
				originMod = index[def.originFile]
			}
			resolved := resolveOriginBindings(originMod, def.origin, &mod.remaining)
			var matched []propResolvedServer
			seenInst := make(map[serverInstanceKey]bool)
			for _, v := range resolved {
				if v.role == def.expectedRole && !seenInst[v.instance] {
					seenInst[v.instance] = true
					matched = append(matched, v)
				}
			}
			if len(matched) == 0 {
				if def.fallbackGap != "" {
					if def.fallbackRes {
						r := mod.fallbackResourceIDs.New(mod.lang, mod.path, nil, nil, &def.site, def.fallbackResList)
						mod.remaining -= 256 + len(r.ResourceID) + 32*len(r.Parameters)
						mod.result.Resources = append(mod.result.Resources, r)
						mod.resourceTargets = append(mod.resourceTargets, resourceTarget{listed: def.fallbackResList})
						mod.materializedResources = true
					}
					mod.remaining -= 64 + len(mod.path)
					reason := def.fallbackGap
					if def.fallbackRes {
						reason = "unresolved_resource"
					}
					mod.result.UnresolvedRegistrations = append(mod.result.UnresolvedRegistrations, model.UnresolvedRegistration{
						Path: def.site.Path, Line: def.site.StartLine, Reason: reason,
					})
					addedFallbackGap = true
				}
				continue
			}
			fallbackSlots := collectConstFallbackSlots(def.staged.pendingToolNames)
			var variants []map[propParamSlot]fallbackValue
			if len(fallbackSlots) > 0 {
				variants = buildFallbackVariants(mod, index, fallbackSlots, callSites)
			} else {
				variants = []map[propParamSlot]fallbackValue{nil}
			}
			commit := func(st stagedModule, inst serverInstanceKey, readRes bool) {
				if len(st.pendingToolNames) > 0 && len(fallbackSlots) > 0 {
					// Each variant is charged for the extra materialized tool.
					mod.remaining -= 96 + len(mod.path)
					if mod.remaining < 0 {
						return
					}
				}
				mod.commitStaged(st, inst, readRes, def.site)
			}
			if def.expectedRole != lowServer {
				for _, variant := range variants {
					commit(stagedWithFallbackVariant(def.staged, variant), serverInstanceKey{}, false)
				}
			} else {
				slices.SortFunc(matched, func(a, b propResolvedServer) int {
					return cmpInstanceKey(a.instance, b.instance)
				})
				for _, m := range matched {
					for _, variant := range variants {
						commit(stagedWithFallbackVariant(def.staged, variant), m.instance, def.isReadResource)
					}
				}
			}
		}
		if addedFallbackGap {
			slices.SortStableFunc(mod.result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
				return cmp.Compare(a.Line, b.Line)
			})
		}
	}

	// Expand pending tool names with parameter fallbacks in already-extracted
	// registrations (for example typed-receiver helpers).
	for _, file := range files {
		if ctx.Err() != nil {
			return
		}
		mod := index[file]
		if mod == nil || mod.remaining < 0 || len(mod.pendingToolNames) == 0 {
			continue
		}
		expandPendingFallbackToolNames(mod, index, callSites)
	}
}

func expandPendingFallbackToolNames(mod *moduleSummary, index moduleIndex, callSites map[callTargetKey][]callSiteLiteralInfo) {
	indices := slices.Sorted(maps.Keys(mod.pendingToolNames))
	added := 0
	for _, idx := range indices {
		if mod.remaining < 0 || added >= 64 || idx < 0 || idx >= len(mod.result.Tools) {
			break
		}
		expr := mod.pendingToolNames[idx]
		slots := collectConstFallbackSlots(map[int]*constExpr{idx: expr})
		if len(slots) == 0 {
			continue
		}
		variants := buildFallbackVariants(mod, index, slots, callSites)
		if len(variants) == 0 {
			continue
		}
		mod.pendingToolNames[idx] = substituteFallbackExpr(expr, variants[0], 0)
		for _, variant := range variants[1:] {
			if mod.remaining < 0 || added >= 64 {
				break
			}
			mod.remaining -= 96 + len(mod.path)
			if mod.remaining < 0 {
				break
			}
			newIdx := len(mod.result.Tools)
			clone := mod.result.Tools[idx]
			clone.ToolID = fmt.Sprintf("__fallback_%d__", newIdx)
			mod.result.Tools = append(mod.result.Tools, clone)
			mod.pendingToolNames[newIdx] = substituteFallbackExpr(expr, variant, 0)
			if ref, ok := mod.targets[idx]; ok {
				if mod.targets == nil {
					mod.targets = make(map[int]handlerRef)
				}
				mod.targets[newIdx] = ref
			}
			if pos, ok := mod.targetPositions[idx]; ok && pos > 0 {
				if mod.targetPositions == nil {
					mod.targetPositions = make(map[int]int)
				}
				mod.targetPositions[newIdx] = pos
			}
			if ps, ok := mod.pendingSchemas[idx]; ok {
				if mod.pendingSchemas == nil {
					mod.pendingSchemas = make(map[int]pendingSchema)
				}
				mod.pendingSchemas[newIdx] = ps
			}
			if dk, ok := mod.listings[idx]; ok {
				if mod.listings == nil {
					mod.listings = make(map[int]dispatchKey)
				}
				mod.listings[newIdx] = dk
			}
			if mod.unresolvedToolNames[idx] {
				if mod.unresolvedToolNames == nil {
					mod.unresolvedToolNames = make(map[int]bool)
				}
				mod.unresolvedToolNames[newIdx] = true
			}
			descLen := len(mod.pendingDescs)
			for i := 0; i < descLen; i++ {
				pd := mod.pendingDescs[i]
				if pd.toolIdx == idx {
					pd.toolIdx = newIdx
					mod.pendingDescs = append(mod.pendingDescs, pd)
				}
			}
			annLen := len(mod.pendingAnnotations)
			for i := 0; i < annLen; i++ {
				pa := mod.pendingAnnotations[i]
				if pa.toolIdx == idx {
					pa.toolIdx = newIdx
					mod.pendingAnnotations = append(mod.pendingAnnotations, pa)
				}
			}
			added++
		}
	}
}

func (m *moduleSummary) remapInstanceKey(from, to serverInstanceKey) {
	for idx, dk := range m.listings {
		if dk.instance == from {
			dk.instance = to
			m.listings[idx] = dk
		}
	}
	for i := range m.pendingListings {
		if m.pendingListings[i].instance == from {
			m.pendingListings[i].instance = to
		}
	}
	if ref, ok := m.dispatchers[from]; ok {
		delete(m.dispatchers, from)
		if _, dup := m.dispatchers[to]; dup {
			m.dispatchers[to] = handlerRef{}
		} else {
			m.dispatchers[to] = ref
		}
	}
	if ref, ok := m.resourceReaders[from]; ok {
		delete(m.resourceReaders, from)
		if _, dup := m.resourceReaders[to]; dup {
			m.resourceReaders[to] = handlerRef{}
		} else {
			m.resourceReaders[to] = ref
		}
	}
	if m.resourceLists[from] {
		delete(m.resourceLists, from)
		m.resourceLists[to] = true
	}
	for i := range m.resourceTargets {
		if m.resourceTargets[i].instance == from {
			m.resourceTargets[i].instance = to
		}
	}
	if ref, ok := m.promptReaders[from]; ok {
		delete(m.promptReaders, from)
		if _, dup := m.promptReaders[to]; dup {
			m.promptReaders[to] = handlerRef{}
		} else {
			m.promptReaders[to] = ref
		}
	}
	if m.promptLists[from] {
		delete(m.promptLists, from)
		m.promptLists[to] = true
	}
	for i := range m.promptTargets {
		if m.promptTargets[i].instance == from {
			m.promptTargets[i].instance = to
		}
	}
}

func (m *moduleSummary) commitStaged(st stagedModule, inst serverInstanceKey, deferredReadRes bool, site model.Location) {
	baseTool := len(m.result.Tools)
	if len(st.tools) > 0 {
		m.materializedTools = true
	}
	idMap := make(map[string]string, len(st.tools))
	for i, t := range st.tools {
		newIdx := baseTool + i
		tmpID := fmt.Sprintf("__staged_%d__", newIdx)
		if t.ToolID != "" {
			idMap[t.ToolID] = tmpID
		}
		t.ToolID = tmpID
		m.result.Tools = append(m.result.Tools, t)
		if ref, ok := st.targets[i]; ok {
			m.targets[newIdx] = ref
		}
		if pos, ok := st.targetPositions[i]; ok && pos > 0 {
			if m.targetPositions == nil {
				m.targetPositions = make(map[int]int)
			}
			m.targetPositions[newIdx] = pos
		}
		if ps, ok := st.pendingSchemas[i]; ok {
			m.pendingSchemas[newIdx] = ps
		}
		if dk, ok := st.listings[i]; ok {
			if inst != (serverInstanceKey{}) {
				dk.instance = inst
			}
			m.listings[newIdx] = dk
		}
		if expr, ok := st.pendingToolNames[i]; ok {
			if m.pendingToolNames == nil {
				m.pendingToolNames = make(map[int]*constExpr)
			}
			m.pendingToolNames[newIdx] = expr
		}
		if st.unresolvedToolNames[i] {
			if m.unresolvedToolNames == nil {
				m.unresolvedToolNames = make(map[int]bool)
			}
			m.unresolvedToolNames[newIdx] = true
		}
	}
	for _, pd := range st.pendingDescs {
		pd.toolIdx += baseTool
		m.pendingDescs = append(m.pendingDescs, pd)
	}
	for _, pa := range st.pendingAnnotations {
		pa.toolIdx += baseTool
		m.pendingAnnotations = append(m.pendingAnnotations, pa)
	}
	for _, pl := range st.pendingListings {
		if inst != (serverInstanceKey{}) {
			pl.instance = inst
		}
		m.pendingListings = append(m.pendingListings, pl)
	}
	m.pendingLoops = append(m.pendingLoops, st.pendingLoops...)
	for _, reg := range st.unresolvedRegistrations {
		if deferredReadRes && reg.Reason == "unresolved_resource" {
			continue
		}
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, reg)
	}
	for _, desc := range st.unresolvedDescriptions {
		if tmpID, ok := idMap[desc.ToolID]; ok {
			desc.ToolID = tmpID
		}
		m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, desc)
	}
	for _, ref := range st.dispatchers {
		if _, dup := m.dispatchers[inst]; dup {
			m.dispatchers[inst] = handlerRef{}
		} else {
			m.dispatchers[inst] = ref
		}
	}
	if deferredReadRes {
		m.deferredReadPending = append(m.deferredReadPending, deferredReadResEntry{instance: inst, site: site})
	} else {
		if len(st.resources) > 0 {
			m.materializedResources = true
		}
		for i, r := range st.resources {
			m.result.Resources = append(m.result.Resources, r)
			rt := st.resourceTargets[i]
			if (rt.listed || rt.readerOnly) && inst != (serverInstanceKey{}) {
				rt.instance = inst
			}
			m.resourceTargets = append(m.resourceTargets, rt)
		}
	}
	for _, ref := range st.resourceReaders {
		if _, dup := m.resourceReaders[inst]; dup {
			m.resourceReaders[inst] = handlerRef{}
		} else {
			m.resourceReaders[inst] = ref
		}
	}
	if len(st.resourceLists) > 0 && inst != (serverInstanceKey{}) {
		m.resourceLists[inst] = true
	}
	basePrompt := len(m.result.Prompts)
	for i, p := range st.prompts {
		m.result.Prompts = append(m.result.Prompts, p)
		pt := st.promptTargets[i]
		if (pt.listed || pt.instance != (serverInstanceKey{})) && inst != (serverInstanceKey{}) {
			pt.instance = inst
		}
		m.promptTargets = append(m.promptTargets, pt)
	}
	for idx, expr := range st.pendingPromptNames {
		if m.pendingPromptNames == nil {
			m.pendingPromptNames = make(map[int]*constExpr)
		}
		m.pendingPromptNames[basePrompt+idx] = expr
	}
	for idx := range st.unresolvedPromptNames {
		if m.unresolvedPromptNames == nil {
			m.unresolvedPromptNames = make(map[int]bool)
		}
		m.unresolvedPromptNames[basePrompt+idx] = true
	}
	for _, pf := range st.pendingPromptFields {
		pf.promptIdx += basePrompt
		m.pendingPromptFields = append(m.pendingPromptFields, pf)
	}
	baseInstruction := len(m.result.ServerInstructions)
	for _, pi := range st.pendingInstructions {
		pi.index += baseInstruction
		m.pendingInstructions = append(m.pendingInstructions, pi)
	}
	for _, ref := range st.promptReaders {
		if _, dup := m.promptReaders[inst]; dup {
			m.promptReaders[inst] = handlerRef{}
		} else {
			m.promptReaders[inst] = ref
		}
	}
	for k := range st.promptLists {
		if inst != (serverInstanceKey{}) {
			m.promptLists[inst] = true
		} else {
			m.promptLists[k] = true
		}
	}
}

func buildGlobalDispatchMaps(files []string, index moduleIndex) (map[serverInstanceKey]handlerRef, map[serverInstanceKey]handlerRef, map[serverInstanceKey]bool) {
	dispatchers := make(map[serverInstanceKey]handlerRef)
	readers := make(map[serverInstanceKey]handlerRef)
	lists := make(map[serverInstanceKey]bool)

	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.dispatchers), cmpInstanceKey) {
			if _, dup := dispatchers[k]; dup {
				dispatchers[k] = handlerRef{}
			} else {
				dispatchers[k] = mod.dispatchers[k]
			}
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.resourceReaders), cmpInstanceKey) {
			if _, dup := readers[k]; dup {
				readers[k] = handlerRef{}
			} else {
				readers[k] = mod.resourceReaders[k]
			}
		}
		for _, k := range slices.SortedFunc(maps.Keys(mod.resourceLists), cmpInstanceKey) {
			if mod.resourceLists[k] {
				lists[k] = true
			}
		}
	}
	return dispatchers, readers, lists
}

func (m *moduleSummary) pruneCrossFileReaderOnly(globalLists map[serverInstanceKey]bool) {
	for _, entry := range m.deferredReadPending {
		if !globalLists[entry.instance] {
			site := entry.site
			m.result.Resources = append(m.result.Resources, model.ResourceFact{SourceLocation: &site, Parameters: []string{"uri"}})
			m.resourceTargets = append(m.resourceTargets, resourceTarget{readerOnly: true, instance: entry.instance})
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: site.Path, Line: site.StartLine, Reason: "unresolved_resource",
			})
			m.materializedResources = true
		}
	}
	if len(m.resourceTargets) == 0 {
		return
	}
	var keptRes []model.ResourceFact
	var keptTargets []resourceTarget
	removed := false
	for i, rt := range m.resourceTargets {
		if rt.readerOnly && globalLists[rt.instance] {
			removed = true
			continue
		}
		keptRes = append(keptRes, m.result.Resources[i])
		keptTargets = append(keptTargets, rt)
	}
	if removed {
		m.result.Resources = keptRes
		m.resourceTargets = keptTargets
		m.materializedResources = true
	}
}

func (m *moduleSummary) resolvePendingConsts(index moduleIndex) {
	m.resolvePendingInstructions(index)
	for _, toolIdx := range slices.Sorted(maps.Keys(m.pendingToolNames)) {
		if m.remaining < 0 {
			return
		}
		t := &m.result.Tools[toolIdx]
		if s := m.evalConstString(index, m.pendingToolNames[toolIdx]); s != nil {
			t.Name = *s
			m.unresolvedToolNames[toolIdx] = false
			if dk, ok := m.listings[toolIdx]; ok {
				dk.name = t.Name
				m.listings[toolIdx] = dk
			}
		} else {
			m.unresolvedToolNames[toolIdx] = true
			m.remaining -= 64 + len(m.path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: t.DeclarationLocation.Path, Line: t.DeclarationLocation.StartLine, Reason: "computed_name",
			})
		}
	}
	if m.materializedTools || len(m.pendingToolNames) > 0 {
		m.recomputeToolIDs()
	}

	for _, pa := range m.pendingAnnotations {
		if m.remaining < 0 {
			return
		}
		if pa.toolIdx < 0 || pa.toolIdx >= len(m.result.Tools) {
			continue
		}
		t := &m.result.Tools[pa.toolIdx]
		m.applyAnnotationSummary(index, t, &annotationSummary{ref: pa.ref})
	}
	for _, pd := range m.pendingDescs {
		if m.remaining < 0 {
			return
		}
		t := &m.result.Tools[pd.toolIdx]
		s := m.evalConstString(index, pd.expr)
		if s == nil {
			m.remaining -= 64 + len(t.ToolID) + len(pd.field)
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: pd.field,
			})
			continue
		}
		switch pd.field {
		case "description":
			t.DeclaredDescription = s
			t.DescriptionResolved = true
		case "title":
			t.DeclaredTitle = s
			t.TitleOpaque = false
		case "annotation:title":
			t.Annotations.Title = s
			t.AnnotationTitleOpaque = false
		default:
			if pname, ok := strings.CutPrefix(pd.field, "param:"); ok {
				if pname, ok = strings.CutSuffix(pname, ".description"); ok {
					for k := range t.Parameters {
						if t.Parameters[k].Name == pname {
							t.Parameters[k].Description = s
							t.Parameters[k].DescriptionResolved = true
						}
					}
				}
			}
		}
	}

	m.resolvePendingPrompts(index)
	resChanged := false
	for i := range m.resourceTargets {
		if m.remaining < 0 {
			return
		}
		rt := &m.resourceTargets[i]
		r := &m.result.Resources[i]
		if rt.pendingNameExpr != nil {
			if s := m.evalConstString(index, rt.pendingNameExpr); s != nil {
				r.Name = *s
				resChanged = true
			}
		}
		if rt.pendingURIExpr != nil {
			if s := m.evalConstString(index, rt.pendingURIExpr); s != nil && *s != "" {
				r.URITemplate = *s
				resChanged = true
			} else {
				m.remaining -= 64 + len(m.path)
				m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
					Path: r.SourceLocation.Path, Line: r.SourceLocation.StartLine, Reason: "unresolved_resource",
				})
			}
		}
	}
	if m.materializedResources || resChanged {
		m.recomputeResourceIDs()
	}

	for _, b := range m.bodiesList {
		if m.remaining < 0 {
			return
		}
		for _, pb := range b.pendingBranches {
			name := m.evalConstString(index, pb.expr)
			if name == nil || pb.branch == nil {
				continue
			}
			m.remaining -= 64 + len(*name)
			if pb.key == readResourceSchema {
				b.resourceBranches.Add(*name, pb.prefix, pb.branch)
				continue
			}
			if b.branches == nil {
				b.branches = make(map[string]*model.Location)
			}
			if _, dup := b.branches[*name]; dup {
				b.branches[*name] = nil
			} else {
				b.branches[*name] = pb.branch
				if b.branchReqPos == nil {
					b.branchReqPos = make(map[string]int)
				}
				b.branchReqPos[*name] = max(1, pb.reqPos)
			}
		}
	}
}

func (m *moduleSummary) recomputeToolIDs() {
	if len(m.result.Tools) == 0 {
		return
	}
	order := make([]int, len(m.result.Tools))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := m.result.Tools[a].DeclarationLocation, m.result.Tools[b].DeclarationLocation
		if la.StartLine != lb.StartLine {
			return cmp.Compare(la.StartLine, lb.StartLine)
		}
		return cmp.Compare(la.StartColumn, lb.StartColumn)
	})
	counts := make(map[string]int)
	unnamed := 0
	idMap := make(map[string]string, len(m.result.Tools))
	for _, idx := range order {
		t := &m.result.Tools[idx]
		oldID := t.ToolID
		var namePtr *string
		var ordinal int
		if m.unresolvedToolNames[idx] {
			unnamed++
			ordinal = unnamed
		} else {
			name := t.Name
			namePtr = &name
			counts[name]++
			ordinal = counts[name]
		}
		t.ToolID = model.ToolIDForLanguage(m.lang, m.path, namePtr, ordinal)
		if oldID != "" && oldID != t.ToolID {
			idMap[oldID] = t.ToolID
		}
	}
	for i := range m.result.UnresolvedDescriptions {
		if newID, ok := idMap[m.result.UnresolvedDescriptions[i].ToolID]; ok {
			m.result.UnresolvedDescriptions[i].ToolID = newID
		}
	}
}

func (m *moduleSummary) recomputeResourceIDs() {
	if len(m.result.Resources) == 0 {
		return
	}
	order := make([]int, len(m.result.Resources))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		la, lb := m.result.Resources[a].SourceLocation, m.result.Resources[b].SourceLocation
		if la.StartLine != lb.StartLine {
			return cmp.Compare(la.StartLine, lb.StartLine)
		}
		return cmp.Compare(la.StartColumn, lb.StartColumn)
	})
	var ids facts.ResourceIDs
	for _, idx := range order {
		r := &m.result.Resources[idx]
		rt := m.resourceTargets[idx]
		var namePtr, uriPtr *string
		if r.Name != "" {
			name := r.Name
			namePtr = &name
		}
		if r.URITemplate != "" {
			uri := r.URITemplate
			uriPtr = &uri
		}
		rebuilt := ids.New(m.lang, m.path, namePtr, uriPtr, r.SourceLocation, rt.listed || rt.readerOnly)
		*r = rebuilt
	}
}
