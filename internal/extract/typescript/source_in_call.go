package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

// tsFormalParam is a syntactic formal parameter together with the positional
// index used by a call (excluding a leading `this` type annotation).
type tsFormalParam struct {
	index         int
	paramNode     *sitter.Node
	pattern       *sitter.Node
	name          string
	span          model.Location
	objectPattern bool
	propertyKey   string
}

func (f *sourceFile) chargeSourceInCall(size int) bool {
	if size < 1 {
		size = 1
	}
	f.remaining -= size
	return f.remaining >= 0
}

func tsNodeContains(ancestor, descendant *sitter.Node) bool {
	if ancestor == nil || descendant == nil {
		return false
	}
	for cur, depth := descendant, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if cur.Id() == ancestor.Id() {
			return true
		}
	}
	return false
}

func tsEnclosingFunction(n *sitter.Node) *sitter.Node {
	for cur, depth := n, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if isFunction(cur) {
			return cur
		}
	}
	return nil
}

func tsParamPattern(p *sitter.Node) *sitter.Node {
	if p == nil {
		return nil
	}
	switch p.Kind() {
	case "required_parameter", "optional_parameter":
		if pattern := p.ChildByFieldName("pattern"); pattern != nil {
			return pattern
		}
	case "assignment_pattern":
		if left := p.ChildByFieldName("left"); left != nil {
			return left
		}
	}
	return p
}

func (f *sourceFile) tsFormalParams(fn *sitter.Node) []tsFormalParam {
	if fn == nil {
		return nil
	}
	var raw []*sitter.Node
	if p := fn.ChildByFieldName("parameter"); p != nil {
		raw = append(raw, p)
	} else if list := fn.ChildByFieldName("parameters"); list != nil {
		for child := range children(list) {
			raw = append(raw, child)
		}
	}
	formals := make([]tsFormalParam, 0, len(raw))
	for _, p := range raw {
		pattern := tsParamPattern(p)
		if len(formals) == 0 && kind(pattern) == "this" && p.ChildByFieldName("type") != nil {
			continue
		}
		info := tsFormalParam{paramNode: p, pattern: pattern, span: *f.location(p)}
		if pattern != nil {
			switch kind(pattern) {
			case "identifier":
				info.name = f.text(pattern)
			case "object_pattern":
				info.objectPattern = true
			}
		}
		info.index = len(formals)
		formals = append(formals, info)
	}
	return formals
}

func (f *sourceFile) tsObjectPatternKey(pattern *sitter.Node, srcLoc model.Location, srcNode *sitter.Node, hints []model.Location) (string, bool) {
	if pattern == nil || kind(pattern) != "object_pattern" {
		return "", false
	}
	type fieldInfo struct {
		key  string
		node *sitter.Node
		span model.Location
	}
	var fields []fieldInfo
	for field := range children(pattern) {
		if kind(field) == "spread_element" || kind(field) == "rest_pattern" {
			if facts.Encloses(*f.location(field), srcLoc) || tsNodeContains(field, srcNode) {
				return "", false
			}
			continue
		}
		key := f.pairPatternKey(field)
		fields = append(fields, fieldInfo{key: key, node: field, span: *f.location(field)})
	}
	if len(fields) == 0 {
		return "", false
	}
	// The source span can point at one destructured property directly.
	if srcNode != nil {
		found := ""
		for _, field := range fields {
			if tsNodeContains(field.node, srcNode) || facts.Encloses(field.span, srcLoc) {
				if field.key == "" || (found != "" && found != field.key) {
					return "", false
				}
				found = field.key
			}
		}
		if found != "" {
			return found, true
		}
	} else {
		for _, field := range fields {
			if facts.Encloses(field.span, srcLoc) {
				if field.key == "" {
					return "", false
				}
				return field.key, true
			}
		}
	}
	// Opengrep can focus the whole destructured parameter pattern. Use the
	// through spans inside the same parameter to recover the used property.
	keys := make(map[string]bool)
	for _, hint := range hints {
		if hint.Path != f.path {
			continue
		}
		for _, field := range fields {
			if field.key != "" && facts.Encloses(field.span, hint) {
				keys[field.key] = true
			}
		}
	}
	if len(keys) == 1 {
		for key := range keys {
			return key, true
		}
	}
	if len(fields) == 1 && fields[0].key != "" {
		return fields[0].key, true
	}
	return "", false
}

func (f *sourceFile) tsFormalForSource(srcLoc model.Location, hints []model.Location) (tsFormalParam, *sitter.Node, bool) {
	if srcLoc.Path != f.path || f.rootNode == nil {
		return tsFormalParam{}, nil, false
	}
	srcNode := exactNode(f.rootNode, srcLoc)
	if srcNode == nil {
		return tsFormalParam{}, nil, false
	}
	fn := tsEnclosingFunction(srcNode)
	if fn == nil {
		return tsFormalParam{}, nil, false
	}
	var matched *tsFormalParam
	formals := f.tsFormalParams(fn)
	for i := range formals {
		formal := &formals[i]
		inParam := facts.Encloses(formal.span, srcLoc) || tsNodeContains(formal.paramNode, srcNode)
		if !inParam {
			continue
		}
		inPattern := srcNode.Id() == formal.paramNode.Id() || srcNode.Id() == formal.pattern.Id() ||
			tsNodeContains(formal.pattern, srcNode)
		if !inPattern {
			continue
		}
		if matched != nil {
			return tsFormalParam{}, nil, false
		}
		matched = formal
	}
	if matched == nil {
		return tsFormalParam{}, nil, false
	}
	if matched.objectPattern {
		key, ok := f.tsObjectPatternKey(matched.pattern, srcLoc, srcNode, hints)
		if !ok {
			return tsFormalParam{}, nil, false
		}
		matched.propertyKey = key
	}
	return *matched, fn, true
}

func (f *sourceFile) tsCallAt(callsiteLoc model.Location) (*sitter.Node, *sitter.Node, bool) {
	if callsiteLoc.Path != f.path || f.rootNode == nil {
		return nil, nil, false
	}
	node := exactNode(f.rootNode, callsiteLoc)
	if node == nil {
		return nil, nil, false
	}
	for cur, depth := node, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if kind(cur) != "call_expression" {
			continue
		}
		callee := cur.ChildByFieldName("function")
		if callee == nil {
			continue
		}
		if facts.Encloses(*f.location(callee), callsiteLoc) {
			return cur, callee, true
		}
	}
	return nil, nil, false
}

func (f *sourceFile) tsObjectPropertyValue(obj *sitter.Node, want string) (*sitter.Node, bool) {
	if obj == nil || kind(obj) != "object" {
		return nil, false
	}
	var value *sitter.Node
	for field := range children(obj) {
		var key string
		var candidate *sitter.Node
		switch field.Kind() {
		case "shorthand_property_identifier":
			key = f.text(field)
			candidate = field
		case "pair":
			switch keyNode := field.ChildByFieldName("key"); kind(keyNode) {
			case "property_identifier":
				key = f.text(keyNode)
			case "string":
				if lit := f.literal(keyNode); lit != nil {
					key = *lit
				}
			}
			candidate = field.ChildByFieldName("value")
		case "spread_element", "method_definition":
			return nil, false
		default:
			return nil, false
		}
		if key == "" || candidate == nil {
			return nil, false
		}
		if key == want {
			if value != nil {
				return nil, false
			}
			value = candidate
		}
	}
	if value == nil {
		return nil, false
	}
	return value, true
}

func (f *sourceFile) tsSelectCallArg(call *sitter.Node, formal tsFormalParam) (*sitter.Node, bool) {
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil, false
	}
	var positional []*sitter.Node
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			return nil, false
		}
		positional = append(positional, arg)
	}
	if formal.index < 0 || formal.index >= len(positional) {
		return nil, false
	}
	arg := positional[formal.index]
	if formal.objectPattern && formal.propertyKey != "" {
		unwrapped := unwrapExpr(arg)
		if kind(unwrapped) == "object" {
			return f.tsObjectPropertyValue(unwrapped, formal.propertyKey)
		}
	}
	return arg, true
}

func tsPathCallQualified(q string) bool {
	q = strings.TrimPrefix(q, "node:")
	for _, prefix := range []string{"path.", "path/posix.", "path/win32."} {
		if strings.HasPrefix(q, prefix) {
			switch strings.TrimPrefix(q, prefix) {
			case "join", "resolve":
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) tsRootIdentifier(n *sitter.Node) string {
	cur := unwrapExpr(n)
	for depth := 0; cur != nil && depth < maxDepth; depth++ {
		switch kind(cur) {
		case "identifier":
			return f.text(cur)
		case "member_expression":
			cur = unwrapExpr(cur.ChildByFieldName("object"))
		default:
			return ""
		}
	}
	return ""
}

func tsNodeIsLiteral(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	switch kind(n) {
	case "string", "number", "true", "false", "null", "undefined", "regex", "bigint":
		return true
	case "template_string":
		for child := range children(n) {
			if kind(child) == "template_substitution" {
				return false
			}
		}
		return true
	}
	return false
}

type tsDeriveResult struct {
	formal    tsFormalParam
	hasFormal bool
	valid     bool
}

func tsInvalidDerive() tsDeriveResult { return tsDeriveResult{} }
func tsLiteralDerive() tsDeriveResult { return tsDeriveResult{valid: true} }

func tsSameFormal(a, b tsFormalParam) bool {
	return a.index == b.index && a.span == b.span && a.propertyKey == b.propertyKey
}

func tsCombineDerive(a, b tsDeriveResult) tsDeriveResult {
	if !a.valid || !b.valid {
		return tsInvalidDerive()
	}
	if a.hasFormal && b.hasFormal {
		if tsSameFormal(a.formal, b.formal) {
			return a
		}
		return tsInvalidDerive()
	}
	if a.hasFormal {
		return a
	}
	return b
}

type tsLocalBinding struct {
	simple []*sitter.Node
	other  int
}

type tsDeriveCtx struct {
	f           *sourceFile
	fn          *sitter.Node
	env         *scope
	paramLocals map[string]tsFormalParam
	bindings    map[string]*tsLocalBinding
}

func (ctx *tsDeriveCtx) addSimple(name string, rhs *sitter.Node) {
	if name == "" {
		return
	}
	info := ctx.bindings[name]
	if info == nil {
		info = &tsLocalBinding{}
		ctx.bindings[name] = info
	}
	info.simple = append(info.simple, rhs)
}

func (ctx *tsDeriveCtx) addOther(name string) {
	if name == "" {
		return
	}
	info := ctx.bindings[name]
	if info == nil {
		info = &tsLocalBinding{}
		ctx.bindings[name] = info
	}
	info.other++
}

func (f *sourceFile) tsMarkPatternBindings(pattern *sitter.Node, ctx *tsDeriveCtx, depth int) {
	if pattern == nil || depth > maxDepth || !f.chargeSourceInCall(1) {
		return
	}
	switch pattern.Kind() {
	case "identifier":
		ctx.addOther(f.text(pattern))
	case "shorthand_property_identifier_pattern":
		ctx.addOther(f.text(pattern))
	case "assignment_pattern", "object_assignment_pattern":
		f.tsMarkPatternBindings(pattern.ChildByFieldName("left"), ctx, depth+1)
	case "pair_pattern":
		f.tsMarkPatternBindings(pattern.ChildByFieldName("value"), ctx, depth+1)
	case "rest_pattern":
		f.tsMarkPatternBindings(first(pattern), ctx, depth+1)
	case "object_pattern", "array_pattern":
		for child := range children(pattern) {
			f.tsMarkPatternBindings(child, ctx, depth+1)
		}
	default:
		ctx.addOther(f.text(pattern))
	}
}

func (f *sourceFile) tsScanLocalBindings(n *sitter.Node, ctx *tsDeriveCtx, depth int) bool {
	if n == nil {
		return true
	}
	if depth > maxDepth || !f.chargeSourceInCall(1) {
		return false
	}
	switch n.Kind() {
	case "function_declaration", "function_expression", "arrow_function", "generator_function", "generator_function_declaration", "method_definition", "class_declaration", "class", "class_expression":
		return true
	case "variable_declarator":
		name := n.ChildByFieldName("name")
		value := n.ChildByFieldName("value")
		if kind(name) == "identifier" {
			ctx.addSimple(f.text(name), value)
		} else if name != nil {
			f.tsMarkPatternBindings(name, ctx, 0)
		}
		return f.tsScanLocalBindings(value, ctx, depth+1)
	case "assignment_expression":
		left := n.ChildByFieldName("left")
		right := n.ChildByFieldName("right")
		if kind(left) == "identifier" {
			ctx.addSimple(f.text(left), right)
		} else if kind(left) == "object_pattern" || kind(left) == "array_pattern" {
			f.tsMarkPatternBindings(left, ctx, 0)
		}
		return f.tsScanLocalBindings(right, ctx, depth+1)
	case "augmented_assignment_expression":
		if left := n.ChildByFieldName("left"); kind(left) == "identifier" {
			ctx.addOther(f.text(left))
		}
		for child := range children(n) {
			if !f.tsScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	case "update_expression":
		if arg := n.ChildByFieldName("argument"); kind(arg) == "identifier" {
			ctx.addOther(f.text(arg))
		}
		for child := range children(n) {
			if !f.tsScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	case "for_in_statement":
		if left := n.ChildByFieldName("left"); kind(left) == "identifier" {
			ctx.addOther(f.text(left))
		} else if left != nil && (kind(left) == "object_pattern" || kind(left) == "array_pattern") {
			f.tsMarkPatternBindings(left, ctx, 0)
		}
		for child := range children(n) {
			if !f.tsScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	default:
		for child := range children(n) {
			if !f.tsScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	}
}

func (f *sourceFile) tsBuildDeriveCtx(fn *sitter.Node, env *scope) (*tsDeriveCtx, bool) {
	ctx := &tsDeriveCtx{
		f:           f,
		fn:          fn,
		env:         env,
		paramLocals: make(map[string]tsFormalParam),
		bindings:    make(map[string]*tsLocalBinding),
	}
	for _, formal := range f.tsFormalParams(fn) {
		if !formal.objectPattern {
			if formal.name != "" {
				ctx.paramLocals[formal.name] = formal
			}
			continue
		}
		for field := range children(formal.pattern) {
			key := f.pairPatternKey(field)
			local := field
			if kind(local) == "pair_pattern" {
				local = local.ChildByFieldName("value")
			}
			if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
				local = local.ChildByFieldName("left")
			}
			if key == "" || (kind(local) != "shorthand_property_identifier_pattern" && kind(local) != "identifier") {
				continue
			}
			item := formal
			item.propertyKey = key
			item.name = f.text(local)
			ctx.paramLocals[f.text(local)] = item
		}
	}
	if body := fn.ChildByFieldName("body"); body != nil {
		if !f.tsScanLocalBindings(body, ctx, 0) {
			return nil, false
		}
	}
	return ctx, true
}

func (f *sourceFile) tsWrapperCallAllowed(call *sitter.Node, env *scope, ctx *tsDeriveCtx) bool {
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if callee == nil {
		return false
	}
	if kind(callee) == "identifier" {
		if f.text(callee) == "String" {
			if ctx != nil {
				if _, ok := ctx.paramLocals["String"]; ok || ctx.bindings["String"] != nil {
					return false
				}
			}
			if env != nil {
				if _, bound := env.lookup("String"); bound {
					return false
				}
			}
			return true
		}
	}
	if ctx != nil {
		if root := f.tsRootIdentifier(callee); root != "" {
			if _, ok := ctx.paramLocals[root]; ok || ctx.bindings[root] != nil {
				return false
			}
		}
	}
	if env != nil {
		if ref := f.reference(callee, env); tsPathCallQualified(ref.qualified) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsDeriveExpr(n *sitter.Node, ctx *tsDeriveCtx, depth int, seen map[uintptr]bool) tsDeriveResult {
	if n == nil || depth > maxDepth || !f.chargeSourceInCall(2) {
		return tsInvalidDerive()
	}
	n = unwrapExpr(n)
	if n == nil {
		return tsInvalidDerive()
	}
	if tsNodeIsLiteral(n) {
		return tsLiteralDerive()
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if name == "undefined" {
			if _, ok := ctx.paramLocals[name]; !ok && ctx.bindings[name] == nil {
				return tsLiteralDerive()
			}
		}
		if formal, ok := ctx.paramLocals[name]; ok {
			if info := ctx.bindings[name]; info != nil && (info.other != 0 || len(info.simple) != 0) {
				return tsInvalidDerive()
			}
			return tsDeriveResult{formal: formal, hasFormal: true, valid: true}
		}
		info := ctx.bindings[name]
		if info == nil || info.other != 0 || len(info.simple) != 1 {
			return tsInvalidDerive()
		}
		rhs := info.simple[0]
		if rhs == nil || rhs.StartByte() > n.StartByte() {
			return tsInvalidDerive()
		}
		if seen[rhs.Id()] {
			return tsInvalidDerive()
		}
		seen[rhs.Id()] = true
		res := f.tsDeriveExpr(rhs, ctx, depth+1, seen)
		delete(seen, rhs.Id())
		return res
	case "member_expression":
		obj := n.ChildByFieldName("object")
		base := f.tsDeriveExpr(obj, ctx, depth+1, seen)
		if !base.valid {
			return tsInvalidDerive()
		}
		return base
	case "subscript_expression":
		obj := n.ChildByFieldName("object")
		base := f.tsDeriveExpr(obj, ctx, depth+1, seen)
		if !base.valid {
			return tsInvalidDerive()
		}
		return base
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) != "+" {
			return tsInvalidDerive()
		}
		left := f.tsDeriveExpr(n.ChildByFieldName("left"), ctx, depth+1, seen)
		right := f.tsDeriveExpr(n.ChildByFieldName("right"), ctx, depth+1, seen)
		return tsCombineDerive(left, right)
	case "template_string":
		res := tsLiteralDerive()
		for child := range children(n) {
			switch kind(child) {
			case "string_fragment", "escape_sequence":
				continue
			case "template_substitution":
				exprs := 0
				for expr := range children(child) {
					sub := f.tsDeriveExpr(expr, ctx, depth+1, seen)
					res = tsCombineDerive(res, sub)
					exprs++
				}
				if exprs == 0 {
					return tsInvalidDerive()
				}
			default:
				return tsInvalidDerive()
			}
		}
		return res
	case "call_expression":
		if !f.tsWrapperCallAllowed(n, ctx.env, ctx) {
			return tsInvalidDerive()
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return tsInvalidDerive()
		}
		res := tsLiteralDerive()
		for arg := range children(args) {
			if kind(arg) == "spread_element" {
				return tsInvalidDerive()
			}
			sub := f.tsDeriveExpr(arg, ctx, depth+1, seen)
			res = tsCombineDerive(res, sub)
		}
		return res
	default:
		return tsInvalidDerive()
	}
}

func (f *sourceFile) tsDeriveIntermediateFormal(expr *sitter.Node, callerFn *sitter.Node, env *scope) (tsFormalParam, bool) {
	ctx, ok := f.tsBuildDeriveCtx(callerFn, env)
	if !ok {
		return tsFormalParam{}, false
	}
	res := f.tsDeriveExpr(expr, ctx, 0, make(map[uintptr]bool))
	if !res.valid || !res.hasFormal {
		return tsFormalParam{}, false
	}
	return res.formal, true
}

type tsSlotResult struct {
	slots []facts.Slot
	uri   bool
	valid bool
}

func tsInvalidSlot() tsSlotResult { return tsSlotResult{} }
func tsLiteralSlot() tsSlotResult { return tsSlotResult{valid: true} }

func tsAddSlotResult(res *tsSlotResult, slot facts.Slot, uri bool) {
	if slot.Position == 0 {
		return
	}
	if len(res.slots) == 0 {
		res.slots = append(res.slots, slot)
		res.uri = uri
		return
	}
	for _, existing := range res.slots {
		if existing == slot {
			return
		}
	}
	res.slots = append(res.slots, slot)
}

func tsCombineSlots(a, b tsSlotResult) tsSlotResult {
	if !a.valid || !b.valid {
		return tsInvalidSlot()
	}
	out := tsSlotResult{valid: true}
	for _, s := range a.slots {
		tsAddSlotResult(&out, s, a.uri)
	}
	for _, s := range b.slots {
		tsAddSlotResult(&out, s, b.uri)
	}
	if len(out.slots) > 1 {
		return tsInvalidSlot()
	}
	return out
}

func (f *sourceFile) tsCollectOwnerSlots(n *sitter.Node, env *scope, owner *sitter.Node, depth int, seen map[uintptr]bool) tsSlotResult {
	if n == nil || env == nil || owner == nil || depth > maxDepth || !f.chargeSourceInCall(4) {
		return tsInvalidSlot()
	}
	if seen[n.Id()] {
		return tsInvalidSlot()
	}
	n = unwrapExpr(n)
	if n == nil {
		return tsInvalidSlot()
	}
	if tsNodeIsLiteral(n) {
		return tsLiteralSlot()
	}
	switch n.Kind() {
	case "identifier":
		if slot, isURI := f.inputSlotDetail(n, env, owner); slot.Position != 0 {
			res := tsSlotResult{valid: true}
			tsAddSlotResult(&res, slot, isURI)
			return res
		}
		b, found := env.lookup(f.text(n))
		if found {
			if b.srcOwner == owner.Id() && b.srcSlot.Position != 0 {
				res := tsSlotResult{valid: true}
				tsAddSlotResult(&res, b.srcSlot, false)
				return res
			}
			if b.constant != nil && !f.mutated[b.constant.Id()] && tsNodeIsLiteral(f.constantValue(b.constant)) {
				return tsLiteralSlot()
			}
		}
		if f.text(n) == "undefined" {
			if _, found := env.lookup("undefined"); !found {
				return tsLiteralSlot()
			}
		}
		return tsInvalidSlot()
	case "member_expression":
		if slot, isURI := f.inputSlotDetail(n, env, owner); slot.Position != 0 {
			res := tsSlotResult{valid: true}
			tsAddSlotResult(&res, slot, isURI)
			return res
		}
		obj := n.ChildByFieldName("object")
		propNode := n.ChildByFieldName("property")
		if obj == nil || kind(propNode) != "property_identifier" && kind(propNode) != "private_property_identifier" {
			return tsInvalidSlot()
		}
		base := f.tsCollectOwnerSlots(obj, env, owner, depth+1, seen)
		if !base.valid || len(base.slots) != 1 || base.slots[0].Field != "" {
			return tsInvalidSlot()
		}
		slot := base.slots[0]
		slot.Field = f.text(propNode)
		res := tsSlotResult{valid: true}
		tsAddSlotResult(&res, slot, base.uri)
		return res
	case "subscript_expression":
		if slot, isURI := f.inputSlotDetail(n, env, owner); slot.Position != 0 {
			res := tsSlotResult{valid: true}
			tsAddSlotResult(&res, slot, isURI)
			return res
		}
		obj := n.ChildByFieldName("object")
		index := n.ChildByFieldName("index")
		if obj == nil || index == nil {
			return tsInvalidSlot()
		}
		key := ""
		if lit := f.literal(index); lit != nil {
			key = *lit
		} else if kind(index) == "number" {
			key = f.text(index)
		}
		if key == "" {
			return tsInvalidSlot()
		}
		base := f.tsCollectOwnerSlots(obj, env, owner, depth+1, seen)
		if !base.valid || len(base.slots) != 1 || base.slots[0].Field != "" {
			return tsInvalidSlot()
		}
		slot := base.slots[0]
		slot.Field = key
		res := tsSlotResult{valid: true}
		tsAddSlotResult(&res, slot, base.uri)
		return res
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) != "+" {
			return tsInvalidSlot()
		}
		left := f.tsCollectOwnerSlots(n.ChildByFieldName("left"), env, owner, depth+1, seen)
		right := f.tsCollectOwnerSlots(n.ChildByFieldName("right"), env, owner, depth+1, seen)
		return tsCombineSlots(left, right)
	case "template_string":
		res := tsLiteralSlot()
		for child := range children(n) {
			switch kind(child) {
			case "string_fragment", "escape_sequence":
				continue
			case "template_substitution":
				exprs := 0
				for expr := range children(child) {
					sub := f.tsCollectOwnerSlots(expr, env, owner, depth+1, seen)
					res = tsCombineSlots(res, sub)
					exprs++
				}
				if exprs == 0 {
					return tsInvalidSlot()
				}
			default:
				return tsInvalidSlot()
			}
		}
		return res
	case "call_expression":
		if !f.tsWrapperCallAllowed(n, env, nil) {
			return tsInvalidSlot()
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return tsInvalidSlot()
		}
		res := tsLiteralSlot()
		for arg := range children(args) {
			if kind(arg) == "spread_element" {
				return tsInvalidSlot()
			}
			sub := f.tsCollectOwnerSlots(arg, env, owner, depth+1, seen)
			res = tsCombineSlots(res, sub)
		}
		return res
	default:
		return tsInvalidSlot()
	}
}

func (f *sourceFile) tsResolveOwnerSlotExpr(n *sitter.Node, env *scope, owner *sitter.Node) (facts.Slot, bool, bool) {
	res := f.tsCollectOwnerSlots(n, env, owner, 0, make(map[uintptr]bool))
	if !res.valid || len(res.slots) != 1 || res.slots[0].Position == 0 {
		return facts.Slot{}, false, false
	}
	return res.slots[0], res.uri, true
}

func (f *sourceFile) tsTraceEnclosedByOwnerParam(loc model.Location, params []facts.Formal) bool {
	for _, p := range params {
		if facts.Encloses(p.Span, loc) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsSourceInCallLocal(m opengrep.SinkMatch) bool {
	if len(m.SourceCalls) == 0 || len(m.TaintTrace) == 0 || m.TaintTrace[0].Path != f.path {
		return false
	}
	for _, call := range m.SourceCalls {
		if call.Path != f.path {
			return false
		}
	}
	return true
}

// rebaseSourceInCall resolves an intrafile source_in_call chain from the
// innermost helper parameter back to the enclosing handler. It fails closed on
// literals, unknown calls, ambiguous chains, and calls outside the handler.
func (f *sourceFile) rebaseSourceInCall(m opengrep.SinkMatch, owner *sitter.Node, env *scope) (opengrep.SinkMatch, facts.Slot, bool, bool) {
	if owner == nil || env == nil || !f.tsSourceInCallLocal(m) {
		return opengrep.SinkMatch{}, facts.Slot{}, false, false
	}
	target, calleeFn, ok := f.tsFormalForSource(m.TaintTrace[0], m.TaintTrace[1:])
	if !ok {
		return opengrep.SinkMatch{}, facts.Slot{}, false, false
	}
	ownerBody := f.body(owner)
	if len(ownerBody.graph.Params) == 0 {
		return opengrep.SinkMatch{}, facts.Slot{}, false, false
	}
	seen := map[uintptr]bool{calleeFn.Id(): true}
	for idx := len(m.SourceCalls) - 1; idx >= 0; idx-- {
		call, _, ok := f.tsCallAt(m.SourceCalls[idx])
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false, false
		}
		callerFn := tsEnclosingFunction(call)
		if callerFn == nil || seen[callerFn.Id()] {
			return opengrep.SinkMatch{}, facts.Slot{}, false, false
		}
		arg, ok := f.tsSelectCallArg(call, target)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false, false
		}
		if idx == 0 {
			if callerFn.Id() != owner.Id() {
				return opengrep.SinkMatch{}, facts.Slot{}, false, false
			}
			slot, isURI, ok := f.tsResolveOwnerSlotExpr(arg, env, owner)
			if !ok {
				return opengrep.SinkMatch{}, facts.Slot{}, false, false
			}
			if target.objectPattern && target.propertyKey != "" && slot.Field == "" {
				slot.Field = target.propertyKey
			}
			if slot.Position < 1 || slot.Position > len(ownerBody.graph.Params) {
				return opengrep.SinkMatch{}, facts.Slot{}, false, false
			}
			formal := ownerBody.graph.Params[slot.Position-1]
			rebased := m
			if len(m.TaintTrace) > 0 {
				trace := make([]model.Location, len(m.TaintTrace))
				copy(trace, m.TaintTrace)
				trace[0] = formal.Span
				rebased.TaintTrace = trace
			} else {
				rebased.TaintTrace = []model.Location{formal.Span}
			}
			rebased.TaintedParameter = formal.Name
			return rebased, slot, isURI, true
		}
		mid, ok := f.tsDeriveIntermediateFormal(arg, callerFn, env)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false, false
		}
		target = mid
		seen[callerFn.Id()] = true
	}
	return opengrep.SinkMatch{}, facts.Slot{}, false, false
}

// tsSinkParamFormals identifies one unambiguous owner formal parameter from
// the parameter spans emitted inside a sink_in_call trace node.
func tsSinkParamFormals(formals []facts.Formal, params []model.Location) (int, model.Location, bool) {
	if len(params) == 0 {
		return 0, model.Location{}, false
	}
	matched := -1
	var matchedLoc model.Location
	for _, loc := range params {
		found := -1
		for i, p := range formals {
			if facts.Encloses(p.Span, loc) {
				if found != -1 {
					return 0, model.Location{}, false
				}
				found = i
			}
		}
		if found == -1 {
			continue
		}
		if matched != -1 && matched != found {
			return 0, model.Location{}, false
		}
		matched, matchedLoc = found, loc
	}
	return matched, matchedLoc, matched != -1
}

func (f *sourceFile) tsFormalPropertyKeyForLoc(owner *sitter.Node, graphParams []facts.Formal, index int, loc model.Location) (string, bool) {
	if owner == nil || index < 0 || index >= len(graphParams) {
		return "", false
	}
	formalSpan := graphParams[index].Span
	var formal *tsFormalParam
	formals := f.tsFormalParams(owner)
	for i := range formals {
		if formals[i].span == formalSpan {
			formal = &formals[i]
			break
		}
	}
	if formal == nil || !formal.objectPattern || formal.pattern == nil {
		return "", false
	}
	return f.tsObjectPatternKey(formal.pattern, loc, nil, []model.Location{loc})
}
