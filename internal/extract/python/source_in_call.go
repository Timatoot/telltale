package python

import (
	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type pyFormal struct {
	index       int
	name        string
	node        *sitter.Node
	nameNode    *sitter.Node
	span        model.Location
	variadic    bool
	keywordOnly bool
}

func (f *sourceFile) chargeSourceInCall(size int) bool {
	if size < 1 {
		size = 1
	}
	f.remaining -= size
	return f.remaining >= 0
}

func pyNodeContains(ancestor, descendant *sitter.Node) bool {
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

func pyEnclosingFunction(n *sitter.Node) *sitter.Node {
	for cur, depth := n, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		switch cur.Kind() {
		case "lambda":
			return nil
		case "function_definition":
			return cur
		}
	}
	return nil
}

func pyFormalNameNode(f *sourceFile, p *sitter.Node) *sitter.Node {
	if p == nil {
		return nil
	}
	if name := parameterName(p); name != nil {
		return name
	}
	cur := p
	for depth := 0; cur != nil && depth < 8; depth++ {
		if cur.Kind() == "identifier" {
			return cur
		}
		switch cur.Kind() {
		case "typed_parameter", "typed_default_parameter", "default_parameter", "list_splat_pattern", "dictionary_splat_pattern":
			cur = firstChild(cur)
		default:
			return nil
		}
	}
	return nil
}

func pyIsVariadicParameter(p *sitter.Node) bool {
	cur := p
	for depth := 0; cur != nil && depth < 8; depth++ {
		switch cur.Kind() {
		case "list_splat_pattern", "dictionary_splat_pattern":
			return true
		case "typed_parameter", "typed_default_parameter", "default_parameter":
			cur = firstChild(cur)
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) pyFunctionFormals(fn *sitter.Node) ([]pyFormal, bool) {
	if fn == nil {
		return nil, false
	}
	params := fn.ChildByFieldName("parameters")
	if params == nil {
		return nil, false
	}
	keywordOnly := false
	var formals []pyFormal
	for param := range children(params) {
		switch param.Kind() {
		case "positional_separator":
			continue
		case "keyword_separator":
			keywordOnly = true
			continue
		}
		nameNode := pyFormalNameNode(f, param)
		if nameNode == nil {
			return nil, false
		}
		variadic := pyIsVariadicParameter(param)
		info := pyFormal{
			index:       len(formals),
			name:        f.text(nameNode),
			node:        param,
			nameNode:    nameNode,
			span:        *f.location(param),
			variadic:    variadic,
			keywordOnly: keywordOnly,
		}
		formals = append(formals, info)
		if variadic {
			keywordOnly = true
		}
	}
	return formals, true
}

func (f *sourceFile) pyIsStaticDecorator(expr *sitter.Node) bool {
	if expr == nil {
		return false
	}
	switch expr.Kind() {
	case "identifier":
		switch f.text(expr) {
		case "staticmethod", "builtins.staticmethod":
			return true
		}
	case "attribute":
		if f.text(expr) == "builtins.staticmethod" {
			return true
		}
	case "call":
		return f.pyIsStaticDecorator(expr.ChildByFieldName("function"))
	}
	return false
}

// pyFunctionBoundOffset returns 1 for an instance/class method whose binding
// consumes its first formal (self/cls), and 0 for module functions and static
// methods. Ambiguous class-method receiver layouts fail closed.
func (f *sourceFile) pyFunctionBoundOffset(fn *sitter.Node, formals []pyFormal) (int, bool) {
	if fn == nil {
		return 0, false
	}
	parent := fn.Parent()
	if parent != nil && parent.Kind() == "decorated_definition" {
		for child := range children(parent) {
			if child.Kind() != "decorator" {
				continue
			}
			if f.pyIsStaticDecorator(firstChild(child)) {
				return 0, true
			}
		}
		parent = parent.Parent()
	}
	if parent == nil || parent.Kind() != "block" {
		return 0, true
	}
	classDef := parent.Parent()
	if classDef == nil || classDef.Kind() != "class_definition" {
		return 0, true
	}
	if len(formals) == 0 || (formals[0].name != "self" && formals[0].name != "cls") {
		return 0, false
	}
	return 1, true
}

func (f *sourceFile) pyFormalForSource(srcLoc model.Location) (pyFormal, *sitter.Node, int, bool) {
	if srcLoc.Path != f.path || f.rootNode == nil {
		return pyFormal{}, nil, 0, false
	}
	srcNode := spanNode(f.rootNode, srcLoc)
	if srcNode == nil {
		return pyFormal{}, nil, 0, false
	}
	fn := pyEnclosingFunction(srcNode)
	if fn == nil {
		return pyFormal{}, nil, 0, false
	}
	formals, ok := f.pyFunctionFormals(fn)
	if !ok {
		return pyFormal{}, nil, 0, false
	}
	var matched *pyFormal
	for i := range formals {
		formal := &formals[i]
		nameLoc := *f.location(formal.nameNode)
		if facts.Encloses(nameLoc, srcLoc) || pyNodeContains(formal.nameNode, srcNode) {
			if matched != nil {
				return pyFormal{}, nil, 0, false
			}
			matched = formal
		}
	}
	if matched == nil || matched.name == "self" || matched.name == "cls" || matched.variadic {
		return pyFormal{}, nil, 0, false
	}
	boundOffset, ok := f.pyFunctionBoundOffset(fn, formals)
	if !ok {
		return pyFormal{}, nil, 0, false
	}
	if boundOffset > 0 && matched.index == 0 {
		return pyFormal{}, nil, 0, false
	}
	return *matched, fn, boundOffset, true
}

func (f *sourceFile) pyCallAt(callsiteLoc model.Location) (*sitter.Node, *sitter.Node, bool) {
	if callsiteLoc.Path != f.path || f.rootNode == nil {
		return nil, nil, false
	}
	node := spanNode(f.rootNode, callsiteLoc)
	if node == nil {
		return nil, nil, false
	}
	for cur, depth := node, 0; cur != nil && depth < maxDepth; cur, depth = cur.Parent(), depth+1 {
		if cur.Kind() != "call" {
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

func (f *sourceFile) pySelectCallArg(call *sitter.Node, formal pyFormal, boundOffset int) (*sitter.Node, bool) {
	if formal.variadic {
		return nil, false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil, false
	}
	var positional []*sitter.Node
	keyword := make(map[string][]*sitter.Node)
	for arg := range children(args) {
		switch arg.Kind() {
		case "list_splat", "dictionary_splat":
			return nil, false
		case "keyword_argument":
			nameNode := arg.ChildByFieldName("name")
			value := arg.ChildByFieldName("value")
			if nameNode == nil || value == nil {
				return nil, false
			}
			keyword[f.text(nameNode)] = append(keyword[f.text(nameNode)], value)
		default:
			positional = append(positional, arg)
		}
	}
	targetPos := formal.index - boundOffset
	if boundOffset > 0 {
		callee := call.ChildByFieldName("function")
		if callee == nil || callee.Kind() != "attribute" {
			return nil, false
		}
	}
	if targetPos < 0 {
		return nil, false
	}
	if formal.name != "" {
		if values := keyword[formal.name]; len(values) > 0 {
			if len(values) != 1 {
				return nil, false
			}
			if targetPos >= 0 && targetPos < len(positional) {
				return nil, false
			}
			return values[0], true
		}
	}
	if formal.keywordOnly {
		return nil, false
	}
	if targetPos >= len(positional) {
		return nil, false
	}
	return positional[targetPos], true
}

func pyNodeIsLiteral(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "integer", "float", "true", "false", "none":
		return true
	case "string":
		for child := range children(n) {
			if child.Kind() == "interpolation" {
				return false
			}
		}
		return true
	}
	return false
}

func pyStringInterpolationExprs(n *sitter.Node, out *[]*sitter.Node, depth int) bool {
	if n == nil || depth > maxDepth {
		return false
	}
	for child := range children(n) {
		if child.Kind() != "interpolation" {
			continue
		}
		found := false
		for expr := range children(child) {
			switch expr.Kind() {
			case "type_conversion", "format_specifier":
				continue
			}
			*out = append(*out, expr)
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func (f *sourceFile) pyRootIdentifier(n *sitter.Node) string {
	cur := n
	for depth := 0; cur != nil && depth < maxDepth; depth++ {
		for cur.Kind() == "parenthesized_expression" {
			cur = firstChild(cur)
		}
		if cur == nil {
			return ""
		}
		switch cur.Kind() {
		case "identifier":
			return f.text(cur)
		case "attribute":
			cur = cur.ChildByFieldName("object")
		case "subscript":
			cur = cur.ChildByFieldName("value")
		case "call":
			cur = cur.ChildByFieldName("function")
		default:
			return ""
		}
	}
	return ""
}

func pyAllowedWrapperQualified(q string) bool {
	switch q {
	case "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "os.path.join", "posixpath.join":
		return true
	}
	return false
}

func (f *sourceFile) pyWrapperQualified(n *sitter.Node, env *scope, ctx *pyDeriveCtx) string {
	cur := n
	for depth := 0; cur != nil && depth < 8; depth++ {
		if cur.Kind() == "parenthesized_expression" {
			cur = firstChild(cur)
			continue
		}
		break
	}
	if cur == nil {
		return ""
	}
	switch cur.Kind() {
	case "identifier":
		name := f.text(cur)
		if ctx != nil {
			if _, ok := ctx.paramLocals[name]; ok || ctx.bindings[name] != nil {
				return ""
			}
		}
		if name == "str" {
			if ctx != nil && ctx.env != nil && ctx.env.hasName(name) {
				return ""
			}
			if env != nil && env.hasName(name) {
				return ""
			}
			return "builtins.str"
		}
		if env != nil {
			return env.resolve(name)
		}
		return ""
	case "attribute":
		root := f.pyRootIdentifier(cur)
		if ctx != nil && root != "" {
			if _, ok := ctx.paramLocals[root]; ok || ctx.bindings[root] != nil {
				return ""
			}
		}
		if env != nil {
			return env.resolve(f.text(cur))
		}
		return ""
	}
	return ""
}

func (f *sourceFile) pyWrapperCallAllowed(call *sitter.Node, env *scope, ctx *pyDeriveCtx) bool {
	callee := call.ChildByFieldName("function")
	if callee == nil {
		return false
	}
	q := f.pyWrapperQualified(callee, env, ctx)
	return q == "builtins.str" || pyAllowedWrapperQualified(q)
}

func pyCombineDerive(a, b pyDeriveResult) pyDeriveResult {
	if !a.valid || !b.valid {
		return pyDeriveResult{}
	}
	if a.hasFormal && b.hasFormal {
		if a.formal.index == b.formal.index && a.formal.span == b.formal.span {
			return a
		}
		return pyDeriveResult{}
	}
	if a.hasFormal {
		return a
	}
	return b
}

type pyDeriveResult struct {
	formal    pyFormal
	hasFormal bool
	valid     bool
}

func pyLiteralDerive() pyDeriveResult { return pyDeriveResult{valid: true} }

type pyLocalBinding struct {
	simple []*sitter.Node
	other  int
}

type pyDeriveCtx struct {
	f           *sourceFile
	fn          *sitter.Node
	env         *scope
	paramLocals map[string]pyFormal
	bindings    map[string]*pyLocalBinding
}

func (ctx *pyDeriveCtx) addSimple(name string, rhs *sitter.Node) {
	if name == "" {
		return
	}
	info := ctx.bindings[name]
	if info == nil {
		info = &pyLocalBinding{}
		ctx.bindings[name] = info
	}
	info.simple = append(info.simple, rhs)
}

func (ctx *pyDeriveCtx) addOther(name string) {
	if name == "" {
		return
	}
	info := ctx.bindings[name]
	if info == nil {
		info = &pyLocalBinding{}
		ctx.bindings[name] = info
	}
	info.other++
}

func (f *sourceFile) pyMarkPatternOther(pattern *sitter.Node, ctx *pyDeriveCtx, depth int) {
	if pattern == nil || depth > maxDepth || !f.chargeSourceInCall(1) {
		return
	}
	switch pattern.Kind() {
	case "identifier":
		ctx.addOther(f.text(pattern))
	case "pattern_list", "tuple_pattern", "list_pattern", "as_pattern":
		for child := range children(pattern) {
			f.pyMarkPatternOther(child, ctx, depth+1)
		}
	default:
		// Attribute/subscript targets rebind no local identifier.
		if pattern.Kind() != "attribute" && pattern.Kind() != "subscript" {
			for child := range children(pattern) {
				f.pyMarkPatternOther(child, ctx, depth+1)
			}
		}
	}
}

func (f *sourceFile) pyScanLocalBindings(n *sitter.Node, ctx *pyDeriveCtx, depth int) bool {
	if n == nil {
		return true
	}
	if depth > maxDepth || !f.chargeSourceInCall(1) {
		return false
	}
	switch n.Kind() {
	case "function_definition", "lambda", "class_definition":
		return true
	case "assignment":
		left := n.ChildByFieldName("left")
		right := n.ChildByFieldName("right")
		if left != nil {
			if left.Kind() == "identifier" {
				ctx.addSimple(f.text(left), right)
			} else if left.Kind() != "attribute" && left.Kind() != "subscript" {
				f.pyMarkPatternOther(left, ctx, 0)
			}
		}
		return f.pyScanLocalBindings(right, ctx, depth+1)
	case "augmented_assignment":
		left := n.ChildByFieldName("left")
		if left != nil {
			if left.Kind() == "identifier" {
				ctx.addOther(f.text(left))
			} else {
				f.pyMarkPatternOther(left, ctx, 0)
			}
		}
		return f.pyScanLocalBindings(n.ChildByFieldName("right"), ctx, depth+1)
	case "delete_statement":
		for child := range children(n) {
			if child.Kind() == "identifier" {
				ctx.addOther(f.text(child))
			} else {
				f.pyMarkPatternOther(child, ctx, 0)
			}
		}
		return true
	case "for_statement":
		left := n.ChildByFieldName("left")
		if left != nil {
			if left.Kind() == "identifier" {
				ctx.addOther(f.text(left))
			} else {
				f.pyMarkPatternOther(left, ctx, 0)
			}
		}
		for child := range children(n) {
			if left != nil && child.Id() == left.Id() {
				continue
			}
			if !f.pyScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	case "as_pattern":
		if alias := n.ChildByFieldName("alias"); alias != nil {
			f.pyMarkPatternOther(alias, ctx, 0)
		}
		for child := range children(n) {
			if !f.pyScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	default:
		for child := range children(n) {
			if !f.pyScanLocalBindings(child, ctx, depth+1) {
				return false
			}
		}
		return true
	}
}

func (f *sourceFile) pyBuildDeriveCtx(fn *sitter.Node, env *scope) (*pyDeriveCtx, bool) {
	formals, ok := f.pyFunctionFormals(fn)
	if !ok {
		return nil, false
	}
	boundOffset, ok := f.pyFunctionBoundOffset(fn, formals)
	if !ok {
		return nil, false
	}
	ctx := &pyDeriveCtx{
		f:           f,
		fn:          fn,
		env:         env,
		paramLocals: make(map[string]pyFormal),
		bindings:    make(map[string]*pyLocalBinding),
	}
	for i, formal := range formals {
		if i < boundOffset || formal.name == "" {
			continue
		}
		ctx.paramLocals[formal.name] = formal
	}
	if body := fn.ChildByFieldName("body"); body != nil {
		if !f.pyScanLocalBindings(body, ctx, 0) {
			return nil, false
		}
	}
	return ctx, true
}

func (f *sourceFile) pyDeriveExpr(n *sitter.Node, ctx *pyDeriveCtx, depth int, seen map[uintptr]bool) pyDeriveResult {
	if n == nil || depth > maxDepth || !f.chargeSourceInCall(2) {
		return pyDeriveResult{}
	}
	for depthParen := 0; n != nil && n.Kind() == "parenthesized_expression" && depthParen < maxDepth; depthParen++ {
		n = firstChild(n)
	}
	if n == nil {
		return pyDeriveResult{}
	}
	if pyNodeIsLiteral(n) {
		return pyLiteralDerive()
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if formal, ok := ctx.paramLocals[name]; ok {
			if info := ctx.bindings[name]; info != nil && (info.other != 0 || len(info.simple) != 0) {
				return pyDeriveResult{}
			}
			return pyDeriveResult{formal: formal, hasFormal: true, valid: true}
		}
		info := ctx.bindings[name]
		if info == nil || info.other != 0 || len(info.simple) != 1 {
			return pyDeriveResult{}
		}
		rhs := info.simple[0]
		if rhs == nil || rhs.StartByte() > n.StartByte() {
			return pyDeriveResult{}
		}
		if seen[rhs.Id()] {
			return pyDeriveResult{}
		}
		seen[rhs.Id()] = true
		res := f.pyDeriveExpr(rhs, ctx, depth+1, seen)
		delete(seen, rhs.Id())
		return res
	case "attribute":
		return f.pyDeriveExpr(n.ChildByFieldName("object"), ctx, depth+1, seen)
	case "subscript":
		return f.pyDeriveExpr(n.ChildByFieldName("value"), ctx, depth+1, seen)
	case "binary_operator":
		op := f.text(n.ChildByFieldName("operator"))
		if op != "+" && op != "/" {
			return pyDeriveResult{}
		}
		left := f.pyDeriveExpr(n.ChildByFieldName("left"), ctx, depth+1, seen)
		right := f.pyDeriveExpr(n.ChildByFieldName("right"), ctx, depth+1, seen)
		return pyCombineDerive(left, right)
	case "string":
		var exprs []*sitter.Node
		if !pyStringInterpolationExprs(n, &exprs, 0) {
			return pyDeriveResult{}
		}
		if len(exprs) == 0 {
			return pyLiteralDerive()
		}
		res := pyLiteralDerive()
		for _, expr := range exprs {
			res = pyCombineDerive(res, f.pyDeriveExpr(expr, ctx, depth+1, seen))
		}
		return res
	case "concatenated_string":
		res := pyLiteralDerive()
		count := 0
		for child := range children(n) {
			res = pyCombineDerive(res, f.pyDeriveExpr(child, ctx, depth+1, seen))
			count++
		}
		if count == 0 {
			return pyDeriveResult{}
		}
		return res
	case "call":
		if !f.pyWrapperCallAllowed(n, ctx.env, ctx) {
			return pyDeriveResult{}
		}
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return pyDeriveResult{}
		}
		res := pyLiteralDerive()
		for arg := range children(args) {
			switch arg.Kind() {
			case "list_splat", "dictionary_splat", "keyword_argument":
				return pyDeriveResult{}
			}
			res = pyCombineDerive(res, f.pyDeriveExpr(arg, ctx, depth+1, seen))
		}
		return res
	default:
		return pyDeriveResult{}
	}
}

func (f *sourceFile) pyDeriveIntermediateFormal(expr *sitter.Node, callerFn *sitter.Node, env *scope) (pyFormal, bool) {
	ctx, ok := f.pyBuildDeriveCtx(callerFn, env)
	if !ok {
		return pyFormal{}, false
	}
	res := f.pyDeriveExpr(expr, ctx, 0, make(map[uintptr]bool))
	if !res.valid || !res.hasFormal {
		return pyFormal{}, false
	}
	return res.formal, true
}

type pySlotResult struct {
	slots []facts.Slot
	valid bool
}

func pyLiteralSlot() pySlotResult { return pySlotResult{valid: true} }
func pyInvalidSlot() pySlotResult { return pySlotResult{} }

func pyAddSlot(res *pySlotResult, slot facts.Slot) {
	if slot.Position == 0 {
		return
	}
	for _, existing := range res.slots {
		if existing == slot {
			return
		}
	}
	res.slots = append(res.slots, slot)
}

func pyCombineSlots(a, b pySlotResult) pySlotResult {
	if !a.valid || !b.valid {
		return pyInvalidSlot()
	}
	out := pySlotResult{valid: true}
	for _, s := range a.slots {
		pyAddSlot(&out, s)
	}
	for _, s := range b.slots {
		pyAddSlot(&out, s)
	}
	if len(out.slots) > 1 {
		return pyInvalidSlot()
	}
	return out
}

func (f *sourceFile) pyCollectOwnerSlots(n *sitter.Node, env *scope, owner *facts.FunctionSummary, depth int, seen map[uintptr]bool) pySlotResult {
	if n == nil || env == nil || owner == nil || depth > maxDepth || !f.chargeSourceInCall(4) {
		return pyInvalidSlot()
	}
	if seen[n.Id()] {
		return pyInvalidSlot()
	}
	for n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth {
		n = firstChild(n)
		depth++
	}
	if n == nil {
		return pyInvalidSlot()
	}
	if pyNodeIsLiteral(n) {
		return pyLiteralSlot()
	}
	switch n.Kind() {
	case "identifier":
		name := f.text(n)
		if name == "self" || name == "cls" {
			return pyInvalidSlot()
		}
		b := env.lookup(name)
		if f.pyBindingOwnedBy(owner, b) && b.slot.Position != 0 {
			res := pySlotResult{valid: true}
			pyAddSlot(&res, b.slot)
			return res
		}
		if b.constant != nil || (b.constVal != nil && b.constVal.kind == constExprString) {
			return pyLiteralSlot()
		}
		return pyInvalidSlot()
	case "attribute":
		obj := n.ChildByFieldName("object")
		attr := n.ChildByFieldName("attribute")
		if obj == nil || attr == nil {
			return pyInvalidSlot()
		}
		base := f.pyCollectOwnerSlots(obj, env, owner, depth+1, seen)
		if !base.valid || len(base.slots) != 1 || base.slots[0].Field != "" {
			return pyInvalidSlot()
		}
		slot := base.slots[0]
		slot.Field = f.text(attr)
		res := pySlotResult{valid: true}
		pyAddSlot(&res, slot)
		return res
	case "subscript":
		value := n.ChildByFieldName("value")
		sub := n.ChildByFieldName("subscript")
		if value == nil || sub == nil {
			return pyInvalidSlot()
		}
		key := ""
		if lit := f.literal(sub); lit != nil {
			key = *lit
		} else if sub.Kind() == "integer" {
			key = f.text(sub)
		}
		if key == "" {
			return pyInvalidSlot()
		}
		base := f.pyCollectOwnerSlots(value, env, owner, depth+1, seen)
		if !base.valid || len(base.slots) != 1 || base.slots[0].Field != "" {
			return pyInvalidSlot()
		}
		slot := base.slots[0]
		slot.Field = key
		res := pySlotResult{valid: true}
		pyAddSlot(&res, slot)
		return res
	case "call":
		callee := n.ChildByFieldName("function")
		args := n.ChildByFieldName("arguments")
		if callee == nil || args == nil {
			return pyInvalidSlot()
		}
		if callee.Kind() == "attribute" && f.text(callee.ChildByFieldName("attribute")) == "get" {
			obj := callee.ChildByFieldName("object")
			if obj == nil {
				return pyInvalidSlot()
			}
			base := f.pyCollectOwnerSlots(obj, env, owner, depth+1, seen)
			if !base.valid || len(base.slots) != 1 || base.slots[0].Field != "" {
				return pyInvalidSlot()
			}
			var positional []*sitter.Node
			for arg := range children(args) {
				switch arg.Kind() {
				case "list_splat", "dictionary_splat", "keyword_argument":
					return pyInvalidSlot()
				default:
					positional = append(positional, arg)
				}
			}
			if len(positional) < 1 || len(positional) > 2 {
				return pyInvalidSlot()
			}
			key := f.literal(positional[0])
			if key == nil {
				return pyInvalidSlot()
			}
			if len(positional) == 2 {
				extra := f.pyCollectOwnerSlots(positional[1], env, owner, depth+1, seen)
				if !extra.valid || len(extra.slots) != 0 {
					return pyInvalidSlot()
				}
			}
			slot := base.slots[0]
			slot.Field = *key
			res := pySlotResult{valid: true}
			pyAddSlot(&res, slot)
			return res
		}
		if !f.pyWrapperCallAllowed(n, env, nil) {
			return pyInvalidSlot()
		}
		res := pySlotResult{valid: true}
		for arg := range children(args) {
			switch arg.Kind() {
			case "list_splat", "dictionary_splat", "keyword_argument":
				return pyInvalidSlot()
			}
			res = pyCombineSlots(res, f.pyCollectOwnerSlots(arg, env, owner, depth+1, seen))
		}
		return res
	case "binary_operator":
		op := f.text(n.ChildByFieldName("operator"))
		if op != "+" && op != "/" {
			return pyInvalidSlot()
		}
		left := f.pyCollectOwnerSlots(n.ChildByFieldName("left"), env, owner, depth+1, seen)
		right := f.pyCollectOwnerSlots(n.ChildByFieldName("right"), env, owner, depth+1, seen)
		return pyCombineSlots(left, right)
	case "string":
		var exprs []*sitter.Node
		if !pyStringInterpolationExprs(n, &exprs, 0) {
			return pyInvalidSlot()
		}
		if len(exprs) == 0 {
			return pyLiteralSlot()
		}
		res := pyLiteralSlot()
		for _, expr := range exprs {
			res = pyCombineSlots(res, f.pyCollectOwnerSlots(expr, env, owner, depth+1, seen))
		}
		return res
	case "concatenated_string":
		res := pyLiteralSlot()
		count := 0
		for child := range children(n) {
			res = pyCombineSlots(res, f.pyCollectOwnerSlots(child, env, owner, depth+1, seen))
			count++
		}
		if count == 0 {
			return pyInvalidSlot()
		}
		return res
	default:
		return pyInvalidSlot()
	}
}

func (f *sourceFile) pyResolveOwnerSlotExpr(n *sitter.Node, env *scope, owner *facts.FunctionSummary) (facts.Slot, bool) {
	res := f.pyCollectOwnerSlots(n, env, owner, 0, make(map[uintptr]bool))
	if !res.valid || len(res.slots) != 1 || res.slots[0].Position == 0 {
		return facts.Slot{}, false
	}
	return res.slots[0], true
}

func (f *sourceFile) pyBindingOwnedBy(owner *facts.FunctionSummary, b binding) bool {
	if b.owner == owner {
		return true
	}
	if owner == nil || f.branchOwners == nil {
		return false
	}
	return b.owner != nil && f.branchOwners[owner] == b.owner
}

func (f *sourceFile) pySourceInCallLocal(m opengrep.SinkMatch) bool {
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

func pyTraceInOwnerParams(loc model.Location, params []facts.Formal) bool {
	for _, p := range params {
		if facts.Encloses(p.Span, loc) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyOwnerFunctionForNode(n *sitter.Node) *sitter.Node {
	return pyEnclosingFunction(n)
}

func (f *sourceFile) pyRebaseSourceInCall(m opengrep.SinkMatch, ownerNode *sitter.Node, ownerGraph *facts.FunctionSummary, env *scope) (opengrep.SinkMatch, facts.Slot, bool) {
	if ownerNode == nil || ownerGraph == nil || env == nil || !f.pySourceInCallLocal(m) {
		return opengrep.SinkMatch{}, facts.Slot{}, false
	}
	target, calleeFn, boundOffset, ok := f.pyFormalForSource(m.TaintTrace[0])
	if !ok {
		return opengrep.SinkMatch{}, facts.Slot{}, false
	}
	seen := map[uintptr]bool{calleeFn.Id(): true}
	for idx := len(m.SourceCalls) - 1; idx >= 0; idx-- {
		call, _, ok := f.pyCallAt(m.SourceCalls[idx])
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		callerFn := pyEnclosingFunction(call)
		if callerFn == nil || seen[callerFn.Id()] {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		arg, ok := f.pySelectCallArg(call, target, boundOffset)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		if idx == 0 {
			if callerFn.Id() != ownerNode.Id() {
				return opengrep.SinkMatch{}, facts.Slot{}, false
			}
			slot, ok := f.pyResolveOwnerSlotExpr(arg, env, ownerGraph)
			if !ok || slot.Position < 1 || slot.Position > len(ownerGraph.Params) {
				return opengrep.SinkMatch{}, facts.Slot{}, false
			}
			formal := ownerGraph.Params[slot.Position-1]
			rebased := m
			trace := make([]model.Location, len(m.TaintTrace))
			copy(trace, m.TaintTrace)
			trace[0] = formal.Span
			rebased.TaintTrace = trace
			rebased.TaintedParameter = formal.Name
			return rebased, slot, true
		}
		mid, ok := f.pyDeriveIntermediateFormal(arg, callerFn, env)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		nextFormals, ok := f.pyFunctionFormals(callerFn)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		nextBound, ok := f.pyFunctionBoundOffset(callerFn, nextFormals)
		if !ok {
			return opengrep.SinkMatch{}, facts.Slot{}, false
		}
		target, boundOffset = mid, nextBound
		seen[callerFn.Id()] = true
	}
	return opengrep.SinkMatch{}, facts.Slot{}, false
}

func pySinkParamIndex(formals []facts.Formal, params []model.Location) (int, bool) {
	if len(params) == 0 {
		return 0, false
	}
	matched := -1
	for _, loc := range params {
		found := -1
		for i, p := range formals {
			if facts.Encloses(p.Span, loc) {
				if found != -1 {
					return 0, false
				}
				found = i
			}
		}
		if found == -1 {
			continue
		}
		if matched != -1 && matched != found {
			return 0, false
		}
		matched = found
	}
	return matched, matched != -1
}
