package typescript

import (
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const maxToolListDepth = 12

type objectCollectionKind string

const (
	objectCollectionEntries objectCollectionKind = "entries"
	objectCollectionValues  objectCollectionKind = "values"
	objectCollectionKeys    objectCollectionKind = "keys"
)

type classValueInfo struct {
	fieldInits      map[string]*sitter.Node
	ctorParamFields map[string]int
	ctorFieldParams map[string]int
	ctorFieldExprs  map[string]*sitter.Node
	ctorAssigned    map[string]int
	mutatedFields   map[string]bool
}

func newClassValueInfo() *classValueInfo {
	return &classValueInfo{
		fieldInits:      make(map[string]*sitter.Node),
		ctorParamFields: make(map[string]int),
		ctorFieldParams: make(map[string]int),
		ctorFieldExprs:  make(map[string]*sitter.Node),
		ctorAssigned:    make(map[string]int),
		mutatedFields:   make(map[string]bool),
	}
}

type boundMethodCall struct {
	call   *sitter.Node
	target *sitter.Node
	args   []binding
}

func (f *sourceFile) recordCallTarget(call, fn *sitter.Node, env *scope) {
	if call == nil || fn == nil || env == nil || f.remaining < 0 {
		return
	}
	var target *sitter.Node
	switch kind(fn) {
	case "identifier":
		b, ok := env.lookup(f.text(fn))
		if !ok || b.mutable {
			return
		}
		switch {
		case b.handler != nil:
			target = b.handler
		case b.constant != nil:
			if v := unwrapExpr(b.constant); isFunction(v) {
				target = v
			}
		}
	case "member_expression":
		obj := unwrapExpr(fn.ChildByFieldName("object"))
		if kind(obj) == "this" {
			b := env.lookupField(f.text(fn.ChildByFieldName("property")))
			if !b.mutable && b.handler != nil {
				target = b.handler
			}
		}
	}
	if target != nil && isFunction(target) {
		f.remaining -= 8
		if f.remaining >= 0 {
			f.callTargets[call.Id()] = target
		}
	}
}

func (f *sourceFile) observeBoundMethodCall(call *sitter.Node, env *scope) {
	if call == nil || env == nil || f.remaining < 0 {
		return
	}
	target := f.callTargets[call.Id()]
	if target == nil {
		return
	}
	argsNode := call.ChildByFieldName("arguments")
	if kind(argsNode) != "arguments" {
		return
	}
	var args []binding
	found := false
	for arg := range children(argsNode) {
		if kind(arg) == "spread_element" || len(args) >= 16 {
			return
		}
		vb := f.value(arg, env)
		if vb.boundMethod != "" && registrationReceiver(vb.boundMethod, vb.boundRole) {
			found = true
		}
		args = append(args, vb)
	}
	if !found {
		return
	}
	f.remaining -= 16 + len(args)*8
	if f.remaining >= 0 {
		f.boundMethodCalls = append(f.boundMethodCalls, boundMethodCall{call: call, target: target, args: args})
	}
}

func (f *sourceFile) functionParamNames(fn *sitter.Node) []string {
	var params []*sitter.Node
	if single := fn.ChildByFieldName("parameter"); single != nil {
		params = append(params, single)
	} else if list := fn.ChildByFieldName("parameters"); list != nil {
		for p := range children(list) {
			params = append(params, p)
		}
	}
	out := make([]string, len(params))
	for i, p := range params {
		for depth := 0; depth < 8 && p != nil; depth++ {
			switch p.Kind() {
			case "required_parameter", "optional_parameter":
				p = p.ChildByFieldName("pattern")
			case "identifier":
				out[i] = f.text(p)
				p = nil
			default:
				p = nil
			}
		}
	}
	return out
}

func (f *sourceFile) expandBoundMethodCalls() {
	if len(f.boundMethodCalls) == 0 || f.remaining < 0 {
		return
	}
	type seenKey struct {
		call   uintptr
		method string
		role   role
		inst   serverInstanceKey
	}
	seen := make(map[seenKey]bool)
	for _, bmc := range f.boundMethodCalls {
		if f.remaining < 0 {
			return
		}
		target := bmc.target
		if !isFunction(target) {
			continue
		}
		paramNames := f.functionParamNames(target)
		body := target.ChildByFieldName("body")
		if body == nil {
			continue
		}
		for argIdx, ab := range bmc.args {
			if argIdx >= len(paramNames) || ab.boundMethod == "" || !registrationReceiver(ab.boundMethod, ab.boundRole) {
				continue
			}
			paramName := paramNames[argIdx]
			if paramName == "" {
				continue
			}
			names := make(map[string]binding, len(paramNames))
			for i, pn := range paramNames {
				if pn != "" && i < len(bmc.args) {
					names[pn] = bmc.args[i]
				}
			}
			names[paramName] = ab
			parent := f.fnScopes[target.Id()]
			if parent == nil {
				parent = f.rootScope
			}
			env := &scope{parent: parent, names: names}
			var visit func(*sitter.Node, int)
			visit = func(n *sitter.Node, depth int) {
				if n == nil || depth > maxDepth || f.remaining < 0 {
					return
				}
				f.remaining -= 2
				if n.Id() != body.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
					return
				}
				if kind(n) == "call_expression" {
					callee := unwrapExpr(n.ChildByFieldName("function"))
					if kind(callee) == "identifier" && f.text(callee) == paramName {
						key := seenKey{call: n.Id(), method: ab.boundMethod, role: ab.boundRole, inst: ab.instance}
						if !seen[key] {
							seen[key] = true
							f.registrationCall(n, env, target)
						}
					}
				}
				for c := range children(n) {
					visit(c, depth+1)
				}
			}
			visit(body, 0)
		}
	}
}

func (f *sourceFile) functionReturnExprs(fn *sitter.Node) ([]*sitter.Node, bool) {
	if fn == nil || f.remaining < 0 {
		return nil, false
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil, false
	}
	if kind(body) != "statement_block" {
		return []*sitter.Node{body}, true
	}
	var out []*sitter.Node
	bad := false
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || bad {
			return
		}
		if depth > maxDepth || f.remaining < 0 {
			bad = true
			return
		}
		f.remaining -= 2
		if n.Id() != body.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
			return
		}
		if kind(n) == "return_statement" {
			v := first(n)
			if v == nil {
				bad = true
				return
			}
			out = append(out, v)
			if len(out) > 8 {
				bad = true
			}
			return
		}
		for c := range children(n) {
			visit(c, depth+1)
		}
	}
	visit(body, 0)
	if bad || len(out) == 0 {
		return nil, false
	}
	return out, true
}

func combineToolListParts(parts []*toolListExpr, loc model.Location) *toolListExpr {
	switch len(parts) {
	case 0:
		return nil
	case 1:
		return parts[0]
	default:
		return &toolListExpr{kind: toolListConcat, parts: parts, location: loc}
	}
}

func (f *sourceFile) buildFunctionToolResultExpr(fn *sitter.Node, trail constTrail, depth int, forExport bool) *toolListExpr {
	if fn == nil || depth > maxToolListDepth || f.remaining < 0 || f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] {
		return nil
	}
	returns, ok := f.functionReturnExprs(fn)
	if !ok {
		return nil
	}
	classID := f.methodClass[fn.Id()]
	parts := make([]*toolListExpr, 0, len(returns))
	for _, ret := range returns {
		if f.remaining < 0 {
			return nil
		}
		expr := f.buildToolListExprInClass(ret, trail, depth+1, false, classID)
		if expr == nil {
			return nil
		}
		parts = append(parts, expr)
	}
	return combineToolListParts(parts, *f.location(fn))
}

func (f *sourceFile) returnedListingToolsNode(expr *sitter.Node) (*sitter.Node, bool) {
	if expr == nil || f.remaining < 0 {
		return nil, false
	}
	resolved := unwrapExpr(f.constantValue(expr))
	if kind(resolved) != "object" || f.mutated[resolved.Id()] {
		return nil, false
	}
	obj := f.object(resolved)
	if toolsNode := obj.values["tools"]; toolsNode != nil && obj.values["name"] == nil {
		return toolsNode, true
	}
	return nil, false
}

func (f *sourceFile) looksLikeStaticToolReturn(expr *sitter.Node) bool {
	return f.looksLikeStaticToolReturnDepth(expr, 0)
}

func (f *sourceFile) looksLikeStaticToolReturnDepth(expr *sitter.Node, depth int) bool {
	if expr == nil || depth > maxConstDepth || f.remaining < 0 {
		return false
	}
	resolved := unwrapExpr(f.constantValue(expr))
	if resolved == nil || f.mutated[resolved.Id()] {
		return false
	}
	switch kind(resolved) {
	case "array":
		return true
	case "object":
		obj := f.object(resolved)
		return obj.complete && obj.values["name"] != nil
	case "ternary_expression":
		consequence := resolved.ChildByFieldName("consequence")
		alternative := resolved.ChildByFieldName("alternative")
		if consequence == nil || alternative == nil {
			return false
		}
		return f.looksLikeStaticToolReturnDepth(consequence, depth+1) &&
			f.looksLikeStaticToolReturnDepth(alternative, depth+1)
	case "call_expression":
		if f.objectFreezeCalls[resolved.Id()] {
			arg := onlyArgument(resolved.ChildByFieldName("arguments"))
			return f.looksLikeStaticToolReturnDepth(arg, depth+1)
		}
		if target := f.callTargets[resolved.Id()]; target != nil && f.isIdentityFunction(target) {
			arg := onlyArgument(resolved.ChildByFieldName("arguments"))
			return f.looksLikeStaticToolReturnDepth(arg, depth+1)
		}
		fn := unwrapExpr(resolved.ChildByFieldName("function"))
		if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "concat" {
			if !f.looksLikeStaticToolReturnDepth(fn.ChildByFieldName("object"), depth+1) {
				return false
			}
			for arg := range children(resolved.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" || !f.looksLikeStaticToolReturnDepth(arg, depth+1) {
					return false
				}
			}
			return true
		}
		return false
	default:
		return false
	}
}

func (f *sourceFile) materializeFunctionToolExports() {
	if len(f.exportWrapperCandidates) == 0 || f.remaining < 0 {
		return
	}
	names := slices.Sorted(maps.Keys(f.exportWrapperCandidates))
	for _, name := range names {
		if f.remaining < 0 {
			return
		}
		cand := f.exportWrapperCandidates[name]
		if cand.fnNode == nil || !isFunction(cand.fnNode) || f.mutatedFns[cand.fnNode.Id()] {
			continue
		}
		returns, ok := f.functionReturnExprs(cand.fnNode)
		if !ok {
			continue
		}
		allListing, allTools := true, true
		var listingParts, toolParts []*toolListExpr
		for _, ret := range returns {
			if f.remaining < 0 {
				return
			}
			if toolsNode, isListing := f.returnedListingToolsNode(ret); isListing {
				allTools = false
				expr := f.buildToolListExprInClass(toolsNode, constTrail{}, 1, false, 0)
				if expr == nil {
					allListing = false
					break
				}
				listingParts = append(listingParts, expr)
				continue
			}
			allListing = false
			if !f.looksLikeStaticToolReturn(ret) {
				allTools = false
				break
			}
			expr := f.buildToolListExprInClass(ret, constTrail{}, 1, false, 0)
			if expr == nil {
				allTools = false
				break
			}
			toolParts = append(toolParts, expr)
		}
		if allListing && len(listingParts) > 0 {
			expr := combineToolListParts(listingParts, *f.location(cand.fnNode))
			f.remaining -= 48 + len(name)
			if f.remaining < 0 {
				return
			}
			if f.fnListingExports == nil {
				f.fnListingExports = make(map[string]*toolListExpr)
			}
			f.fnListingExports[name] = expr
		} else if allTools && len(toolParts) > 0 {
			expr := combineToolListParts(toolParts, *f.location(cand.fnNode))
			f.remaining -= 48 + len(name)
			if f.remaining < 0 {
				return
			}
			if f.fnToolExports == nil {
				f.fnToolExports = make(map[string]*toolListExpr)
			}
			f.fnToolExports[name] = expr
		}
	}
}

func (f *sourceFile) resolveProjectionFunction(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	u := unwrapExpr(n)
	if isFunction(u) {
		if f.mutated[u.Id()] || f.mutatedFns[u.Id()] {
			return nil
		}
		return u
	}
	if resolved := unwrapExpr(f.constantValue(u)); isFunction(resolved) {
		if f.mutated[resolved.Id()] || f.mutatedFns[resolved.Id()] {
			return nil
		}
		return resolved
	}
	if fn := f.nodeFuncNodes[u.Id()]; fn != nil && isFunction(fn) {
		if f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] {
			return nil
		}
		return fn
	}
	return nil
}

func (f *sourceFile) projectionParamName(fn *sitter.Node, index int) string {
	params := f.callbackParamPatterns(fn)
	if index < 0 || index >= len(params) || params[index] == nil {
		return ""
	}
	param := params[index]
	if kind(param) == "assignment_pattern" || kind(param) == "object_assignment_pattern" {
		param = param.ChildByFieldName("left")
	}
	if kind(param) != "identifier" {
		return ""
	}
	return f.text(param)
}

func (f *sourceFile) returnProjectsToolName(ret *sitter.Node, paramName string, depth int) bool {
	if ret == nil || paramName == "" || depth > 2 || f.remaining < 0 {
		return false
	}
	ret = unwrapExpr(ret)
	switch kind(ret) {
	case "object":
		obj := f.object(ret)
		nameNode := obj.values["name"]
		return nameNode != nil && f.memberPropNamed(nameNode, paramName, "name")
	case "call_expression":
		if depth >= 2 {
			return false
		}
		arg := first(ret.ChildByFieldName("arguments"))
		if arg == nil || kind(arg) == "spread_element" || !f.identifierNamed(arg, paramName) {
			return false
		}
		helper := f.resolveProjectionFunction(ret.ChildByFieldName("function"))
		if helper == nil {
			return false
		}
		helperParam := f.projectionParamName(helper, 0)
		if helperParam == "" {
			return false
		}
		return f.functionProjectsToolName(helper, helperParam, depth+1)
	default:
		return false
	}
}

func (f *sourceFile) functionProjectsToolName(fn *sitter.Node, paramName string, depth int) bool {
	if fn == nil || paramName == "" || depth > 2 || f.remaining < 0 {
		return false
	}
	returns, ok := f.functionReturnExprs(fn)
	if !ok || len(returns) == 0 {
		return false
	}
	for _, ret := range returns {
		if !f.returnProjectsToolName(ret, paramName, depth) {
			return false
		}
	}
	return true
}

// validateToolListMapCallback accepts projections that preserve each descriptor's
// own name identity, either directly (`t => ({ name: t.name, ... })`) or through
// one local helper whose returns do the same. Dynamic name rewrites fail closed.
func (f *sourceFile) validateToolListMapCallback(cb *sitter.Node) bool {
	fn := f.resolveProjectionFunction(cb)
	if fn == nil || f.remaining < 0 {
		return false
	}
	paramName := f.projectionParamName(fn, 0)
	if paramName == "" {
		return false
	}
	return f.functionProjectsToolName(fn, paramName, 0)
}

func flattenToolListExpr(expr *toolListExpr, loc model.Location) *toolListExpr {
	if expr == nil {
		return nil
	}
	switch expr.kind {
	case toolListCategoryValues:
		return &toolListExpr{kind: toolListCategoryFlat, ref: expr.ref, location: loc}
	case toolListCategoryFlat:
		return expr
	case toolListUnion:
		parts := make([]*toolListExpr, 0, len(expr.parts))
		for _, part := range expr.parts {
			parts = append(parts, flattenToolListExpr(part, loc))
		}
		return &toolListExpr{kind: toolListUnion, parts: parts, location: loc}
	case toolListConcat:
		parts := make([]*toolListExpr, 0, len(expr.parts))
		for _, part := range expr.parts {
			parts = append(parts, flattenToolListExpr(part, loc))
		}
		return &toolListExpr{kind: toolListConcat, parts: parts, location: loc}
	case toolListArray:
		if expr.opaque || len(expr.elements) == 0 {
			return expr
		}
		parts := make([]*toolListExpr, 0, len(expr.elements))
		for _, el := range expr.elements {
			if el.opaque || el.expr == nil {
				parts = append(parts, &toolListExpr{kind: toolListArray, opaque: true, location: el.location})
				continue
			}
			parts = append(parts, el.expr)
		}
		if len(parts) == 1 {
			return parts[0]
		}
		return &toolListExpr{kind: toolListConcat, parts: parts, location: loc}
	default:
		return expr
	}
}

func (f *sourceFile) categoryParamProjection(ret *sitter.Node, param string, depth int) bool {
	if ret == nil || depth > maxConstDepth || f.remaining < 0 || param == "" {
		return false
	}
	u := unwrapExpr(ret)
	if kind(u) == "identifier" && f.text(u) == param {
		return true
	}
	if kind(u) != "call_expression" {
		return false
	}
	fn := unwrapExpr(u.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return false
	}
	obj := unwrapExpr(fn.ChildByFieldName("object"))
	if kind(obj) == "identifier" {
		if f.text(obj) != param {
			return false
		}
	} else if !f.categoryParamProjection(obj, param, depth+1) {
		return false
	}
	switch f.text(fn.ChildByFieldName("property")) {
	case "flat", "filter":
		return true
	case "map":
		cb := onlyArgument(u.ChildByFieldName("arguments"))
		return f.validateToolListMapCallback(cb)
	default:
		return false
	}
}

func (f *sourceFile) validateToolListFlatMapCallback(cb *sitter.Node) bool {
	fn := f.resolveProjectionFunction(cb)
	if fn == nil || f.remaining < 0 {
		return false
	}
	params := f.callbackParamPatterns(fn)
	if len(params) != 1 || kind(params[0]) != "identifier" {
		return false
	}
	param := f.text(params[0])
	if param == "" {
		return false
	}
	returns, ok := f.functionReturnExprs(fn)
	if !ok || len(returns) == 0 {
		return false
	}
	for _, ret := range returns {
		if !f.categoryParamProjection(ret, param, 0) {
			return false
		}
	}
	return true
}

func (f *sourceFile) buildCallToolListExpr(call *sitter.Node, trail constTrail, depth int, forExport bool, classID uint64, loc model.Location) *toolListExpr {
	if call == nil || depth > maxToolListDepth || f.remaining < 0 {
		return nil
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	if f.objectFreezeCalls[call.Id()] {
		return f.buildToolListExprInClass(onlyArgument(call.ChildByFieldName("arguments")), trail, depth+1, forExport, classID)
	}
	if target := f.callTargets[call.Id()]; target != nil && f.isIdentityFunction(target) {
		if arg := onlyArgument(call.ChildByFieldName("arguments")); arg != nil {
			return f.buildToolListExprInClass(arg, trail, depth+1, forExport, classID)
		}
		return nil
	}
	if kind(fn) == "member_expression" {
		prop := f.text(fn.ChildByFieldName("property"))
		switch prop {
		case "map":
			obj := unwrapExpr(fn.ChildByFieldName("object"))
			cb := onlyArgument(call.ChildByFieldName("arguments"))
			if kind(obj) == "call_expression" {
				if collKind, ok := f.objectCollectionCalls[obj.Id()]; ok {
					if cbFn := f.resolveProjectionFunction(cb); cbFn != nil {
						return f.buildRecordCollectionToolList(obj, collKind, cbFn, trail, depth, forExport, loc)
					}
					return nil
				}
			}
			if cb == nil || !f.validateToolListMapCallback(cb) {
				return nil
			}
			return f.buildToolListExprInClass(obj, trail, depth+1, forExport, classID)
		case "flat":
			obj := unwrapExpr(fn.ChildByFieldName("object"))
			expr := f.buildToolListExprInClass(obj, trail, depth+1, forExport, classID)
			return flattenToolListExpr(expr, loc)
		case "flatMap":
			cb := onlyArgument(call.ChildByFieldName("arguments"))
			if cb == nil || !f.validateToolListFlatMapCallback(cb) {
				return nil
			}
			obj := unwrapExpr(fn.ChildByFieldName("object"))
			expr := f.buildToolListExprInClass(obj, trail, depth+1, forExport, classID)
			return flattenToolListExpr(expr, loc)
		case "filter":
			return f.buildToolListExprInClass(fn.ChildByFieldName("object"), trail, depth+1, forExport, classID)
		case "concat":
			base := f.buildToolListExprInClass(fn.ChildByFieldName("object"), trail, depth+1, false, classID)
			if base == nil {
				return nil
			}
			parts := []*toolListExpr{base}
			for arg := range children(call.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" || len(parts) > maxStaticListItems {
					return &toolListExpr{kind: toolListConcat, opaque: true, location: loc}
				}
				part := f.buildToolListExprInClass(arg, trail, depth+1, false, classID)
				if part == nil {
					return &toolListExpr{kind: toolListConcat, opaque: true, location: loc}
				}
				parts = append(parts, part)
			}
			return &toolListExpr{kind: toolListConcat, parts: parts, location: loc}
		}
	}
	if collKind, ok := f.objectCollectionCalls[call.Id()]; ok {
		if collKind != objectCollectionValues && collKind != objectCollectionEntries {
			return nil
		}
		if collKind == objectCollectionValues {
			arg := onlyArgument(call.ChildByFieldName("arguments"))
			if ref, ok := f.categoryMapRefForObject(arg, trail); ok {
				if ref.file != f.path || f.toolCategoryExports[ref.name] != nil {
					return &toolListExpr{kind: toolListCategoryValues, ref: ref, location: loc}
				}
			}
		}
		return f.buildRecordCollectionToolList(call, collKind, nil, trail, depth, forExport, loc)
	}
	if target := f.callTargets[call.Id()]; target != nil {
		return f.buildFunctionToolResultExpr(target, trail, depth, forExport)
	}
	if fn != nil {
		if iref := f.importRefs[fn.Id()]; iref.file != "" && iref.name != "" && iref.name != "*" {
			callExpr := &toolListExpr{kind: toolListCall, ref: iref, location: loc}
			if arg := onlyArgument(call.ChildByFieldName("arguments")); arg != nil {
				if inner := f.buildToolListExprInClass(arg, trail, depth+1, forExport, classID); inner != nil {
					return &toolListExpr{
						kind:     toolListCallOrIdentity,
						ref:      iref,
						parts:    []*toolListExpr{inner, callExpr},
						location: loc,
					}
				}
			}
			return callExpr
		}
	}
	return nil
}

func (f *sourceFile) callbackParamPatterns(fn *sitter.Node) []*sitter.Node {
	if fn == nil {
		return nil
	}
	var raw []*sitter.Node
	if single := fn.ChildByFieldName("parameter"); single != nil {
		raw = append(raw, single)
	} else if list := fn.ChildByFieldName("parameters"); list != nil {
		for p := range children(list) {
			raw = append(raw, p)
		}
	}
	out := make([]*sitter.Node, len(raw))
	for i, p := range raw {
		for depth := 0; depth < 8 && p != nil; depth++ {
			switch kind(p) {
			case "required_parameter", "optional_parameter":
				p = p.ChildByFieldName("pattern")
			default:
				out[i] = p
				p = nil
			}
		}
	}
	return out
}

func (f *sourceFile) identifierNamed(n *sitter.Node, name string) bool {
	n = unwrapExpr(n)
	return name != "" && (kind(n) == "identifier" || kind(n) == "shorthand_property_identifier") && f.text(n) == name
}

func (f *sourceFile) memberPropNamed(n *sitter.Node, objectName, propName string) bool {
	n = unwrapExpr(n)
	if kind(n) != "member_expression" || objectName == "" {
		return false
	}
	obj := unwrapExpr(n.ChildByFieldName("object"))
	return kind(obj) == "identifier" && f.text(obj) == objectName &&
		f.text(n.ChildByFieldName("property")) == propName
}

// validateRecordMapCallback verifies that the callback only projects known
// record fields and never synthesizes a transformed tool name. It reports
// whether the callback projects the record value's own `name` property.
func (f *sourceFile) validateRecordMapCallback(collKind objectCollectionKind, cb *sitter.Node) (bool, bool) {
	if cb == nil || !isFunction(cb) {
		return false, false
	}
	params := f.callbackParamPatterns(cb)
	if len(params) != 1 || params[0] == nil {
		return false, false
	}
	returns, ok := f.functionReturnExprs(cb)
	if !ok || len(returns) != 1 {
		return false, false
	}
	ret := unwrapExpr(returns[0])
	switch collKind {
	case objectCollectionEntries:
		pat := params[0]
		if kind(pat) != "array_pattern" {
			return false, false
		}
		var elems []*sitter.Node
		for el := range children(pat) {
			elems = append(elems, el)
		}
		if len(elems) != 2 || kind(elems[0]) != "identifier" || kind(elems[1]) != "identifier" {
			return false, false
		}
		keyParam, valParam := f.text(elems[0]), f.text(elems[1])
		if keyParam == "" || valParam == "" {
			return false, false
		}
		if kind(ret) != "object" {
			return false, false
		}
		obj := f.object(ret)
		nameNode := obj.values["name"]
		if !obj.complete || nameNode == nil {
			return false, false
		}
		if f.identifierNamed(nameNode, keyParam) {
			return false, true
		}
		if f.memberPropNamed(nameNode, valParam, "name") {
			return true, true
		}
		return false, false
	case objectCollectionValues:
		if kind(params[0]) != "identifier" {
			return false, false
		}
		valParam := f.text(params[0])
		if valParam == "" {
			return false, false
		}
		if f.identifierNamed(ret, valParam) {
			return false, true
		}
		if kind(ret) != "object" {
			return false, false
		}
		obj := f.object(ret)
		nameNode := obj.values["name"]
		if !obj.complete || nameNode == nil {
			return false, false
		}
		return true, f.memberPropNamed(nameNode, valParam, "name")
	case objectCollectionKeys:
		if kind(params[0]) != "identifier" {
			return false, false
		}
		keyParam := f.text(params[0])
		if keyParam == "" {
			return false, false
		}
		if kind(ret) != "object" {
			return false, false
		}
		obj := f.object(ret)
		nameNode := obj.values["name"]
		if !obj.complete || nameNode == nil {
			return false, false
		}
		return false, f.identifierNamed(nameNode, keyParam)
	default:
		return false, false
	}
}

func (f *sourceFile) buildRecordCollectionToolList(collCall *sitter.Node, collKind objectCollectionKind, cb *sitter.Node, trail constTrail, depth int, forExport bool, loc model.Location) *toolListExpr {
	if collCall == nil || depth > maxToolListDepth || f.remaining < 0 {
		return nil
	}
	preserveValueName := false
	if cb != nil {
		var ok bool
		preserveValueName, ok = f.validateRecordMapCallback(collKind, cb)
		if !ok {
			return nil
		}
	}
	arg := onlyArgument(collCall.ChildByFieldName("arguments"))
	if arg == nil {
		return nil
	}
	resolved, _ := f.unwrapToolValue(f.constantValue(arg), false, true)
	resolved = unwrapExpr(resolved)
	if kind(resolved) != "object" || f.mutated[resolved.Id()] {
		return nil
	}
	entries, ok := f.objectWithComputedKeys(resolved, trail, 0)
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
		desc := f.buildToolDesc(entry.value, trail, min(depth+1, maxConstDepth-1), false)
		if desc == nil {
			return nil
		}
		if preserveValueName {
			if desc.name == nil && desc.nameExpr == nil {
				return nil
			}
		} else if collKind != objectCollectionValues || (desc.name == nil && desc.nameExpr == nil) {
			if entry.keyExpr != nil {
				desc.name = nil
				desc.nameExpr = entry.keyExpr
			} else {
				name := entry.key
				desc.name = &name
				desc.nameExpr = nil
			}
		}
		subLoc := desc.location
		sub := &toolListExpr{kind: toolListItem, desc: desc, location: subLoc, identityRefs: desc.identityRefs}
		elements = append(elements, toolListElement{expr: sub, location: subLoc})
	}
	return &toolListExpr{kind: toolListArray, elements: elements, location: loc}
}

func (f *sourceFile) enclosingClassID(n *sitter.Node) uint64 {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == "class" || p.Kind() == "class_declaration" {
			return f.classID(p)
		}
	}
	return 0
}

func (f *sourceFile) buildClassFieldToolList(member *sitter.Node, trail constTrail, depth int, forExport bool, classID uint64) *toolListExpr {
	if member == nil || classID == 0 || f.remaining < 0 {
		return nil
	}
	if kind(unwrapExpr(member.ChildByFieldName("object"))) != "this" {
		return nil
	}
	field := f.text(member.ChildByFieldName("property"))
	if field == "" {
		return nil
	}
	cvi := f.classValues[classID]
	if cvi == nil || cvi.ctorAssigned[field] > 1 || cvi.mutatedFields[field] {
		return nil
	}
	if expr := cvi.ctorFieldExprs[field]; expr != nil {
		return f.buildToolListExprInClass(expr, trail, depth+1, forExport, classID)
	}
	paramIdx, hasParam := cvi.ctorFieldParams[field]
	if !hasParam {
		paramIdx, hasParam = cvi.ctorParamFields[field]
	}
	if hasParam {
		calls := f.newClassCalls[classID]
		if len(calls) == 0 {
			return nil
		}
		parts := make([]*toolListExpr, 0, len(calls))
		for _, call := range calls {
			if f.remaining < 0 {
				return nil
			}
			args := call.ChildByFieldName("arguments")
			if kind(args) != "arguments" {
				return nil
			}
			var argNodes []*sitter.Node
			hasSpread := false
			for arg := range children(args) {
				if kind(arg) == "spread_element" {
					hasSpread = true
					break
				}
				argNodes = append(argNodes, arg)
			}
			if hasSpread || paramIdx >= len(argNodes) {
				return nil
			}
			sub := f.buildToolListExprInClass(argNodes[paramIdx], trail, depth+1, false, f.enclosingClassID(call))
			if sub == nil {
				return nil
			}
			parts = append(parts, sub)
		}
		return combineToolListParts(parts, *f.location(member))
	}
	if init := cvi.fieldInits[field]; init != nil {
		return f.buildToolListExprInClass(init, trail, depth+1, forExport, classID)
	}
	return nil
}

func (f *sourceFile) localListingToolList(call *sitter.Node, depth int) *toolListExpr {
	if call == nil || depth > maxToolListDepth || f.remaining < 0 {
		return nil
	}
	target := f.callTargets[call.Id()]
	if target == nil {
		return nil
	}
	returns, ok := f.functionReturnExprs(target)
	if !ok {
		return nil
	}
	var parts []*toolListExpr
	for _, ret := range returns {
		toolsNode, isListing := f.returnedListingToolsNode(ret)
		if !isListing {
			continue
		}
		expr := f.buildToolListExprInClass(toolsNode, constTrail{}, depth+1, false, f.methodClass[target.Id()])
		if expr == nil {
			return nil
		}
		parts = append(parts, expr)
	}
	return combineToolListParts(parts, *f.location(call))
}
