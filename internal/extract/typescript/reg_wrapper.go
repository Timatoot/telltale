package typescript

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	maxWrapperBodyStmts = 64
	maxWrapperCallArgs  = 6
)

type wrapperArgSourceKind uint8

const (
	wrapSrcNone wrapperArgSourceKind = iota
	wrapSrcParam
	wrapSrcParamField
)

type wrapperArgSource struct {
	kind     wrapperArgSourceKind
	paramIdx int
	field    string
}

type wrapperStaticMidKind uint8

const (
	wrapMidParam wrapperStaticMidKind = iota
	wrapMidStaticString
	wrapMidStaticSchema
	wrapMidStaticAnn
)

type wrapperMidArg struct {
	kind      wrapperStaticMidKind
	src       wrapperArgSource
	staticStr string
	schema    *schemaExpr
	ann       *annotationSummary
}

// regWrapperSpec is a CST-free description of a 1-hop registration wrapper
// function whose body directly forwards arguments into server.registerTool or
// server.tool.
type regWrapperSpec struct {
	method string // "registerTool" or "tool"

	// Receiver resolution: either closed over in the wrapper's defining file
	// (receiverSrc.kind == wrapSrcNone) or forwarded from a wrapper parameter.
	receiverSrc        wrapperArgSource
	receiverConcrete   bool
	receiverOrigin     serverOrigin
	receiverOriginFile string
	receiverFallback   string

	nameSrc wrapperArgSource

	// For server.registerTool(name, config, handler):
	configWholeSrc      wrapperArgSource
	configWholeExcluded []string
	hasDesc             bool
	descSrc             wrapperArgSource
	staticDesc          *string
	descDefault         *string
	hasTitle            bool
	titleSrc            wrapperArgSource
	staticTitle         *string
	titleDefault        *string
	hasSchema           bool
	schemaSrc           wrapperArgSource
	staticSchema        *schemaExpr
	hasOutputSchema     bool
	outputSchemaSrc     wrapperArgSource
	staticOutputSchema  json.RawMessage
	hasAnn              bool
	annSrc              wrapperArgSource
	staticAnn           *annotationSummary

	// For server.tool(name, ...midArgs, handler):
	toolMidArgs []wrapperMidArg

	handlerSrc wrapperArgSource
	handlerPos int // 1-based parameter position receiving tool arguments (>= 1)
}

type wrapperExport struct {
	spec     *regWrapperSpec
	fnID     uint64
	imported importRef
}

type localRegWrapper struct {
	spec        *regWrapperSpec
	fnNode      *sitter.Node
	fnID        uint64
	innerRegIdx int
	// Live CST nodes from the wrapper body used only during same-file extraction.
	staticDescNode   *sitter.Node
	staticTitleNode  *sitter.Node
	staticSchemaNode *sitter.Node
	staticAnnNode    *sitter.Node
	toolStaticMids   []*sitter.Node
}

type wrapperCallArgBinding struct {
	role           role
	instance       serverInstanceKey
	origin         serverOrigin
	objOriginProps map[string]serverOrigin
}

type localWrapperCall struct {
	call        *sitter.Node
	targetFn    *sitter.Node
	owner       *sitter.Node
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	argValues   []wrapperCallArgBinding
}

type importedWrapperCallNode struct {
	call        *sitter.Node
	ref         importRef
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	argValues   []wrapperCallArgBinding
}

type wrapperCallArg struct {
	isUndefined     bool
	isNull          bool
	isStringLike    bool
	isObjectLit     bool
	isEmptyObject   bool
	constStr        *string
	constExpr       *constExpr
	schemaExpr      *schemaExpr
	annotations     *annotationSummary
	annIsOnlyHints  bool
	hasHandler      bool
	handler         handlerRef
	role            role
	instance        serverInstanceKey
	origin          serverOrigin
	fields          map[string]*wrapperCallArg
	fieldsComplete  bool
	rawOutputSchema json.RawMessage
}

type importedWrapperCall struct {
	ref         importRef
	site        model.Location
	inLoop      bool
	hasSpread   bool
	tooManyArgs bool
	args        []*wrapperCallArg
}

type wrapperInnerReg struct {
	fnID         uint64
	deferred     bool
	origin       serverOrigin
	expectedRole role
	fallbackGap  string
	site         model.Location
	staged       stagedModule
	escaped      bool
}

type wrapperExportCandidate struct {
	fnNode   *sitter.Node
	imported importRef
}

func (f *sourceFile) recordFunctionMutation(b binding) {
	if b.handler != nil {
		if f.mutatedFns == nil {
			f.mutatedFns = make(map[uintptr]bool)
		}
		f.mutatedFns[b.handler.Id()] = true
	}
	if b.constant != nil && isFunction(unwrapExpr(b.constant)) {
		if f.mutatedFns == nil {
			f.mutatedFns = make(map[uintptr]bool)
		}
		f.mutatedFns[unwrapExpr(b.constant).Id()] = true
	}
}

func (f *sourceFile) isWrapperNonEscapeUse(n *sitter.Node, env *scope) bool {
	if n == nil {
		return true
	}
	cur := n
	for depth := 0; depth < maxDepth && cur != nil; depth++ {
		p := cur.Parent()
		if p == nil {
			return true
		}
		switch p.Kind() {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion":
			cur = p
			continue
		case "pair_pattern":
			if val := p.ChildByFieldName("value"); val != nil && val.Id() == cur.Id() {
				cur = p
				continue
			}
			return false
		case "pair":
			if val := p.ChildByFieldName("value"); val != nil && val.Id() == cur.Id() {
				cur = p
				continue
			}
			return false
		case "object":
			return f.isWrapperTableObjectValue(p, env)
		case "assignment_pattern", "object_assignment_pattern":
			if left := p.ChildByFieldName("left"); left != nil && left.Id() == cur.Id() {
				cur = p
				continue
			}
			return false
		case "rest_pattern", "object_pattern", "array_pattern":
			cur = p
			continue
		case "function_declaration", "function_expression", "generator_function", "generator_function_declaration", "variable_declarator":
			if name := p.ChildByFieldName("name"); name != nil && name.Id() == cur.Id() {
				return true
			}
			return false
		case "import_specifier", "import_clause", "namespace_import", "export_specifier", "type_query":
			return true
		case "export_statement":
			if val := p.ChildByFieldName("value"); val != nil && val.Id() == cur.Id() {
				return true
			}
			return false
		case "call_expression":
			if fn := p.ChildByFieldName("function"); fn != nil && fn.Id() == cur.Id() {
				return true
			}
			return false
		default:
			return f.isCommonJSExportValue(cur, env)
		}
	}
	return false
}

func (f *sourceFile) isWrapperTableObjectValue(obj *sitter.Node, env *scope) bool {
	if obj == nil {
		return false
	}
	for {
		p := obj.Parent()
		if p == nil {
			return false
		}
		switch p.Kind() {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion":
			obj = p
			continue
		case "return_statement":
			return true
		case "arrow_function":
			body := p.ChildByFieldName("body")
			return body != nil && body.Id() == obj.Id()
		case "variable_declarator":
			if val := p.ChildByFieldName("value"); val == nil || val.Id() != obj.Id() {
				return false
			}
			decl := p.Parent()
			return kind(decl) == "lexical_declaration" && kind(decl.ChildByFieldName("kind")) == "const"
		case "assignment_expression":
			if right := p.ChildByFieldName("right"); right != nil && right.Id() == obj.Id() {
				return f.commonJSExportKind(p, env) == 1
			}
			return false
		case "export_statement":
			if val := p.ChildByFieldName("value"); val != nil && val.Id() == obj.Id() {
				return true
			}
			return false
		default:
			return false
		}
	}
}

func (f *sourceFile) isCommonJSExportValue(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	p := n.Parent()
	if p == nil {
		return false
	}
	// `module.exports = tool`, `exports.tool = tool`, or `module.exports.tool = tool`
	if p.Kind() == "assignment_expression" {
		if right := p.ChildByFieldName("right"); right != nil && right.Id() == n.Id() {
			return f.commonJSExportKind(p, env) != 0
		}
		return false
	}
	// `module.exports = { tool }` or `module.exports = { t: tool }` (ONLY `module.exports = { ... }`)
	if p.Kind() == "pair" {
		if val := p.ChildByFieldName("value"); val == nil || val.Id() != n.Id() {
			return false
		}
		p = p.Parent()
	}
	if kind(p) == "object" && kind(p.Parent()) == "assignment_expression" {
		assign := p.Parent()
		if right := assign.ChildByFieldName("right"); right != nil && right.Id() == p.Id() {
			return f.commonJSExportKind(assign, env) == 1
		}
	}
	return false
}

// commonJSExportKind returns 1 for `module.exports = ...`, 2 for
// `module.exports.<prop> = ...` or un-detached `exports.<prop> = ...`, and 0 otherwise.
func (f *sourceFile) commonJSExportKind(assign *sitter.Node, env *scope) int {
	if kind(assign) != "assignment_expression" || kind(assign.Parent()) != "expression_statement" || kind(assign.Parent().Parent()) != "program" {
		return 0
	}
	left := assign.ChildByFieldName("left")
	if kind(left) != "member_expression" {
		return 0
	}
	obj := left.ChildByFieldName("object")
	key := f.text(left.ChildByFieldName("property"))
	base := f.text(obj)
	result := 2
	switch {
	case kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "exports" && f.text(obj.ChildByFieldName("object")) == "module":
		base = "module"
	case base == "module" && key == "exports":
		result = 1
	case base == "exports" && !f.exportsDetached:
	default:
		return 0
	}
	if _, shadowed := env.lookup(base); shadowed {
		return 0
	}
	return result
}

func (f *sourceFile) observeWrapperEscape(n *sitter.Node, b binding, env *scope) {
	if f.isWrapperNonEscapeUse(n, env) {
		return
	}
	var fnNode *sitter.Node
	switch {
	case b.handler != nil:
		fnNode = b.handler
	case !b.mutable && b.constant != nil && isFunction(unwrapExpr(b.constant)):
		fnNode = unwrapExpr(b.constant)
	}
	if fnNode != nil {
		if f.escapedFns == nil {
			f.escapedFns = make(map[uintptr]bool)
		}
		f.escapedFns[fnNode.Id()] = true
		return
	}
	if !b.mutable && b.ref.file != "" {
		if b.ref.name == "" || b.ref.name == "*" {
			// Namespace/CJS module object (`import * as w` / `const w = require(...)`):
			// static `w.prop` access is checked on the member_expression itself.
			if p := n.Parent(); kind(p) == "member_expression" {
				if obj := p.ChildByFieldName("object"); obj != nil && obj.Id() == n.Id() {
					return
				}
			}
			if f.escapedImportWrappers == nil {
				f.escapedImportWrappers = make(map[importRef]bool)
			}
			f.escapedImportWrappers[importRef{file: b.ref.file, name: "*"}] = true
			return
		}
		if f.escapedImportWrappers == nil {
			f.escapedImportWrappers = make(map[importRef]bool)
		}
		f.escapedImportWrappers[b.ref] = true
	}
}

func (f *sourceFile) observeWrapperCall(call *sitter.Node, env *scope, owner *sitter.Node) {
	if call == nil || f.remaining < 0 {
		return
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return
	}
	args := call.ChildByFieldName("arguments")
	if kind(args) != "arguments" {
		return
	}
	target := f.reference(callee, env)
	if target.mutable || target.boundMethod != "" {
		return
	}
	var targetFn *sitter.Node
	var impRef importRef
	switch {
	case target.handler != nil:
		targetFn = target.handler
	case kind(callee) == "identifier" && target.constant != nil && isFunction(unwrapExpr(target.constant)):
		fn := unwrapExpr(target.constant)
		if call.StartByte() >= fn.EndByte() || (owner != nil && owner.EndByte() <= fn.StartByte()) {
			targetFn = fn
		}
	case target.ref.file != "" && target.ref.name != "" && target.ref.name != "*":
		impRef = target.ref
	default:
		return
	}
	f.remaining -= 16
	if f.remaining < 0 {
		return
	}
	var argValues []wrapperCallArgBinding
	hasSpread := false
	tooManyArgs := false
	count := 0
	for arg := range children(args) {
		if kind(arg) == "spread_element" {
			hasSpread = true
			break
		}
		count++
		if count > maxWrapperCallArgs {
			tooManyArgs = true
			break
		}
		f.remaining -= 8
		if f.remaining < 0 {
			return
		}
		vb := f.value(arg, env)
		argValues = append(argValues, wrapperCallArgBinding{
			role:           vb.role,
			instance:       vb.instance,
			origin:         vb.origin,
			objOriginProps: vb.objOriginProps,
		})
	}
	inLoop := f.inRegistrationLoop(call)
	if targetFn != nil {
		f.localWrapperCalls = append(f.localWrapperCalls, localWrapperCall{
			call:        call,
			targetFn:    targetFn,
			owner:       owner,
			inLoop:      inLoop,
			hasSpread:   hasSpread,
			tooManyArgs: tooManyArgs,
			argValues:   argValues,
		})
		return
	}
	f.importedWrapperCallNodes = append(f.importedWrapperCallNodes, importedWrapperCallNode{
		call:        call,
		ref:         impRef,
		inLoop:      inLoop,
		hasSpread:   hasSpread,
		tooManyArgs: tooManyArgs,
		argValues:   argValues,
	})
}

func (f *sourceFile) analyzeRegWrappers() {
	if len(f.registrations) == 0 {
		return
	}
	regCount := make(map[uintptr]int)
	for _, reg := range f.registrations {
		if reg.call != nil && f.suppressedRegCalls[reg.call.Id()] {
			continue
		}
		if reg.owner != nil {
			regCount[reg.owner.Id()]++
		}
	}
	for i := range f.registrations {
		if f.remaining < 0 {
			return
		}
		reg := &f.registrations[i]
		if reg.call != nil && f.suppressedRegCalls[reg.call.Id()] {
			continue
		}
		fn := reg.owner
		if fn == nil || regCount[fn.Id()] != 1 {
			continue
		}
		if reg.method != "registerTool" && reg.method != "tool" {
			continue
		}
		if reg.gap != "" || reg.deferredGap != "" || reg.loopSpec != nil {
			continue
		}
		if reg.deferred && reg.expectedRole != server {
			continue
		}
		switch fn.Kind() {
		case "function_declaration", "function_expression", "arrow_function":
		case "method_definition":
			switch kind(fn.Parent()) {
			case "object", "class_body":
			default:
				continue
			}
		default:
			continue
		}
		if f.mutated[fn.Id()] || f.mutatedFns[fn.Id()] {
			continue
		}
		lw := f.buildRegWrapper(fn, *reg, i)
		if lw == nil {
			continue
		}
		if f.localWrappers == nil {
			f.localWrappers = make(map[uintptr]*localRegWrapper)
		}
		f.localWrappers[fn.Id()] = lw
		reg.wrapperOwnerFnID = lw.fnID
	}
	if len(f.localWrappers) == 0 || len(f.localWrapperCalls) == 0 {
		return
	}
	// A wrapper method call such as `this.registerTool(...)` matches the SDK
	// registration method name, so suppress its standalone registration record
	// once the call resolves to a local wrapper; expansion handles it instead.
	for _, lwc := range f.localWrapperCalls {
		if lwc.call == nil || lwc.targetFn == nil || f.localWrappers[lwc.targetFn.Id()] == nil {
			continue
		}
		if f.suppressedRegCalls == nil {
			f.suppressedRegCalls = make(map[uintptr]bool)
		}
		f.suppressedRegCalls[lwc.call.Id()] = true
	}
}

func (f *sourceFile) collectMutatedAndShadowedInBody(body *sitter.Node, paramNames map[string]bool, regCall *sitter.Node) map[string]bool {
	bad := make(map[string]bool)
	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || f.remaining < 0 {
			return
		}
		f.remaining--
		if isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration" {
			// Record hoisted/block function or class declarations that shadow an outer name.
			if name := n.ChildByFieldName("name"); kind(name) == "identifier" {
				bad[f.text(name)] = true
			}
			return
		}
		switch n.Kind() {
		case "assignment_expression", "augmented_assignment_expression":
			left := unwrapExpr(n.ChildByFieldName("left"))
			for i := 0; i < maxDepth && (kind(left) == "member_expression" || kind(left) == "subscript_expression"); i++ {
				left = unwrapExpr(left.ChildByFieldName("object"))
			}
			if kind(left) == "identifier" {
				bad[f.text(left)] = true
			}
		case "update_expression":
			arg := unwrapExpr(n.ChildByFieldName("argument"))
			if kind(arg) == "identifier" {
				bad[f.text(arg)] = true
			}
		case "unary_expression":
			if kind(n.ChildByFieldName("operator")) == "delete" {
				arg := unwrapExpr(n.ChildByFieldName("argument"))
				for i := 0; i < maxDepth && (kind(arg) == "member_expression" || kind(arg) == "subscript_expression"); i++ {
					arg = unwrapExpr(arg.ChildByFieldName("object"))
				}
				if kind(arg) == "identifier" {
					bad[f.text(arg)] = true
				}
			}
		case "call_expression":
			fn := unwrapExpr(n.ChildByFieldName("function"))
			if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "assign" {
				if obj := unwrapExpr(fn.ChildByFieldName("object")); kind(obj) == "identifier" && f.text(obj) == "Object" {
					target := unwrapExpr(first(n.ChildByFieldName("arguments")))
					for i := 0; i < maxDepth && (kind(target) == "member_expression" || kind(target) == "subscript_expression"); i++ {
						target = unwrapExpr(target.ChildByFieldName("object"))
					}
					if kind(target) == "identifier" {
						bad[f.text(target)] = true
					}
				}
			}
		case "variable_declarator":
			// Non-const declarations, nested-block declarations, or declarations after regCall
			// are disallowed as straight-line aliases and invalidate any shadowed outer binding.
			declParent := n.Parent()
			isConst := declParent != nil && kind(declParent.ChildByFieldName("kind")) == "const"
			isTopLevel := declParent != nil && declParent.Parent() != nil && declParent.Parent().Id() == body.Id()
			name := n.ChildByFieldName("name")
			if !isConst || !isTopLevel || n.EndByte() > regCall.StartByte() {
				f.collectPatternNames(name, bad, 0)
			} else {
				// Even a top-level const declaration shadowing a parameter name invalidates the parameter.
				names := make(map[string]bool)
				f.collectPatternNames(name, names, 0)
				for k := range names {
					if paramNames[k] {
						bad[k] = true
					}
				}
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	return bad
}

func (f *sourceFile) collectPatternNames(n *sitter.Node, out map[string]bool, depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	switch n.Kind() {
	case "identifier", "shorthand_property_identifier_pattern":
		out[f.text(n)] = true
	case "required_parameter", "optional_parameter":
		f.collectPatternNames(n.ChildByFieldName("pattern"), out, depth+1)
	case "assignment_pattern", "object_assignment_pattern":
		f.collectPatternNames(n.ChildByFieldName("left"), out, depth+1)
	case "rest_pattern":
		f.collectPatternNames(first(n), out, depth+1)
	case "array_pattern", "object_pattern":
		for child := range children(n) {
			if child.Kind() == "pair_pattern" {
				f.collectPatternNames(child.ChildByFieldName("value"), out, depth+1)
			} else {
				f.collectPatternNames(child, out, depth+1)
			}
		}
	}
}

type restConfigBinding struct {
	paramIdx int
	excluded []string
}

func (f *sourceFile) extractWrapperParamPattern(n *sitter.Node, paramIdx int, out map[string]wrapperArgSource, restNames map[string]restConfigBinding) {
	if n == nil {
		return
	}
	switch n.Kind() {
	case "required_parameter", "optional_parameter":
		// Fail closed on parameter default values so defaulted descriptions/titles
		// or schemas are never silently dropped.
		if n.ChildByFieldName("value") != nil {
			return
		}
		f.extractWrapperParamPattern(n.ChildByFieldName("pattern"), paramIdx, out, restNames)
	case "assignment_pattern":
		// JS default parameter value: fail closed.
		return
	case "identifier":
		out[f.text(n)] = wrapperArgSource{kind: wrapSrcParam, paramIdx: paramIdx}
	case "object_pattern":
		var restName string
		var excluded []string
		unknownExcluded := false
		for field := range children(n) {
			if field.Kind() == "rest_pattern" {
				if id := first(field); kind(id) == "identifier" {
					restName = f.text(id)
				}
				continue
			}
			key := f.pairPatternKey(field)
			if key != "" {
				excluded = append(excluded, key)
			} else {
				unknownExcluded = true
			}
			local := field
			if kind(local) == "pair_pattern" {
				local = local.ChildByFieldName("value")
			}
			// Fail closed on destructured property defaults (`{ description = "..." }`).
			if kind(local) == "assignment_pattern" || kind(local) == "object_assignment_pattern" {
				continue
			}
			if key == "" || (kind(local) != "identifier" && kind(local) != "shorthand_property_identifier_pattern") {
				continue
			}
			out[f.text(local)] = wrapperArgSource{kind: wrapSrcParamField, paramIdx: paramIdx, field: key}
		}
		if restName != "" && !unknownExcluded {
			slices.Sort(excluded)
			excluded = slices.Compact(excluded)
			restNames[restName] = restConfigBinding{paramIdx: paramIdx, excluded: excluded}
		}
	}
}

func (f *sourceFile) buildRegWrapper(fn *sitter.Node, reg registration, innerIdx int) *localRegWrapper {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	argsNode := reg.call.ChildByFieldName("arguments")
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
	if reg.method == "registerTool" && len(callArgs) != 3 {
		return nil
	}
	if reg.method == "tool" && (len(callArgs) < 2 || len(callArgs) > 5) {
		return nil
	}

	paramMap := make(map[string]wrapperArgSource)
	restConfigMap := make(map[string]restConfigBinding) // `...config` in `{ name, handler, ...config }`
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

	badNames := f.collectMutatedAndShadowedInBody(body, paramNames, reg.call)
	if f.remaining < 0 {
		return nil
	}
	for name := range badNames {
		delete(paramMap, name)
		delete(restConfigMap, name)
	}

	// Scan straight-line top-level const declarations in fn's body before reg.call.
	localConsts := make(map[string]*sitter.Node)
	if kind(body) == "statement_block" {
		stmts := 0
		for stmt := range children(body) {
			stmts++
			if stmts > maxWrapperBodyStmts {
				return nil
			}
			if stmt.EndByte() > reg.call.StartByte() {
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
					// `const { name, description, inputSchema, handler } = def;`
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
	f.scanWrapperHelperDestructure(body, reg.call.StartByte(), resolveParam, paramAliases, paramNames, badNames)

	// Unwrap `expr ?? fallback` (for string or `{}` defaults) and `expr || {}`
	// (only for empty-object defaults, avoiding `"" || "fallback"` string ambiguity).
	unwrapDefaultParam := func(n *sitter.Node) (src wrapperArgSource, ok bool, defEmptyObj bool, defStr *string) {
		n = resolveLocal(n)
		if s, sok := resolveParam(n); sok {
			return s, true, false, nil
		}
		if kind(n) == "binary_expression" {
			op := f.text(n.ChildByFieldName("operator"))
			if op == "??" || op == "||" {
				if s, sok := resolveParam(n.ChildByFieldName("left")); sok {
					right := unwrapExpr(n.ChildByFieldName("right"))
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

	fnID := f.fnID(fn)
	spec := &regWrapperSpec{
		method:     reg.method,
		handlerPos: 1,
	}
	lw := &localRegWrapper{
		spec:        spec,
		fnNode:      fn,
		fnID:        fnID,
		innerRegIdx: innerIdx,
	}

	// Determine receiver provenance: parameter of this wrapper vs outer scope.
	if reg.deferred {
		if (reg.origin.kind == originParam || reg.origin.kind == originParamProp) && reg.origin.fnID == fnID {
			if reg.origin.kind == originParam {
				spec.receiverSrc = wrapperArgSource{kind: wrapSrcParam, paramIdx: reg.origin.paramIdx}
			} else {
				spec.receiverSrc = wrapperArgSource{kind: wrapSrcParamField, paramIdx: reg.origin.paramIdx, field: reg.origin.prop}
			}
			spec.receiverFallback = reg.fallbackGap
		} else {
			spec.receiverOrigin = reg.origin
			spec.receiverOriginFile = f.path
			spec.receiverFallback = reg.fallbackGap
		}
	} else {
		spec.receiverConcrete = true
	}

	// Name argument (arg 0) MUST come from a wrapper parameter.
	nameSrc, ok := resolveParam(callArgs[0])
	if !ok {
		return nil
	}
	spec.nameSrc = nameSrc

	// Resolve handler argument (last argument of registerTool/tool).
	handlerArg := callArgs[len(callArgs)-1]
	hSrc, hPos, hOK := f.resolveWrapperHandlerArg(fn, handlerArg, resolveLocal, resolveParam, nameSrc)
	if !hOK {
		return nil
	}
	spec.handlerSrc = hSrc
	spec.handlerPos = hPos

	switch reg.method {
	case "registerTool":
		cfgNode := resolveLocal(callArgs[1])
		cfgSrc, cfgOK := resolveParam(cfgNode)
		switch {
		case cfgOK:
			spec.configWholeSrc = cfgSrc
		case kind(cfgNode) == "identifier":
			if restBind, isRest := restConfigMap[f.text(cfgNode)]; isRest {
				spec.configWholeSrc = wrapperArgSource{kind: wrapSrcParam, paramIdx: restBind.paramIdx}
				spec.configWholeExcluded = restBind.excluded
			} else {
				return nil
			}
		case kind(cfgNode) == "object":
			if baseSrc, ok := f.spreadConfigBaseSource(cfgNode, resolveParam); ok {
				spec.configWholeSrc = baseSrc
				if obj := f.object(cfgNode); obj.values["outputSchema"] != nil {
					spec.hasOutputSchema = true
					oNode := resolveLocal(obj.values["outputSchema"])
					if src, sok, _, defStr := unwrapDefaultParam(oNode); sok && defStr == nil {
						spec.outputSchemaSrc = src
					} else if raw := f.captureRawJSONSchema(oNode); len(raw) > 0 {
						spec.staticOutputSchema = raw
					}
				}
				break
			}
			obj := f.object(cfgNode)
			if !obj.complete {
				return nil
			}
			for _, key := range slices.Sorted(maps.Keys(obj.values)) {
				val := obj.values[key]
				switch key {
				case "description":
					spec.hasDesc = true
					if src, sok, defEmpty, defStr := unwrapDefaultParam(val); sok && !defEmpty {
						spec.descSrc = src
						spec.descDefault = defStr
					} else if lit := f.constString(val); lit != nil {
						spec.staticDesc = lit
						lw.staticDescNode = val
					} else {
						return nil
					}
				case "title":
					spec.hasTitle = true
					if src, sok, defEmpty, defStr := unwrapDefaultParam(val); sok && !defEmpty {
						spec.titleSrc = src
						spec.titleDefault = defStr
					} else if lit := f.constString(val); lit != nil {
						spec.staticTitle = lit
						lw.staticTitleNode = val
					} else {
						return nil
					}
				case "inputSchema":
					spec.hasSchema = true
					sNode := resolveLocal(val)
					schemaBound := false
					if src, sok, _, defStr := unwrapDefaultParam(sNode); sok && defStr == nil {
						spec.schemaSrc = src
						schemaBound = true
					} else if inner := f.unwrapZodObjectWrapperArg(sNode); inner != nil {
						if src, sok, _, defStr := unwrapDefaultParam(inner); sok && defStr == nil {
							spec.schemaSrc = src
							schemaBound = true
						}
					}
					if !schemaBound {
						if se := f.buildSchemaExpr(sNode, constTrail{}, 0, false); se != nil && (se.hasImport() || isValidToolSchemaKind(se.summary.kind)) {
							spec.staticSchema = se
							lw.staticSchemaNode = sNode
						} else {
							return nil
						}
					}
				case "annotations":
					spec.hasAnn = true
					aNode := resolveLocal(val)
					if src, sok, _, defStr := unwrapDefaultParam(aNode); sok && defStr == nil {
						spec.annSrc = src
					} else if kind(aNode) == "object" {
						spec.staticAnn = f.summarizeAnnotations(aNode)
						lw.staticAnnNode = aNode
					} else {
						return nil
					}
				case "outputSchema":
					spec.hasOutputSchema = true
					oNode := resolveLocal(val)
					if src, sok, _, defStr := unwrapDefaultParam(oNode); sok && defStr == nil {
						spec.outputSchemaSrc = src
					} else if raw := f.captureRawJSONSchema(oNode); len(raw) > 0 {
						spec.staticOutputSchema = raw
					}
				case "_meta", "icons", "execution":
					// Non-input metadata fields ignored by tool extraction.
				default:
					return nil
				}
			}
		default:
			return nil
		}

	case "tool":
		mids := callArgs[1 : len(callArgs)-1]
		for _, mid := range mids {
			mNode := resolveLocal(mid)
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
	}

	return lw
}

func (f *sourceFile) unwrapZodObjectWrapperArg(n *sitter.Node) *sitter.Node {
	n = unwrapExpr(n)
	if kind(n) != "call_expression" {
		return nil
	}
	if info, ok := f.zodCalls[n.Id()]; !ok || info.method != "object" {
		return nil
	}
	return onlyArgument(n.ChildByFieldName("arguments"))
}

func isHintsOnlyObject(f *sourceFile, n *sitter.Node) bool {
	obj := f.object(n)
	if !obj.complete || len(obj.values) == 0 {
		return false
	}
	hasHint := false
	for k, v := range obj.values {
		if f.parameterCall(v).typ != "" {
			return false
		}
		switch k {
		case "readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint", "title":
			switch kind(unwrapExpr(v)) {
			case "true", "false", "string", "template_string":
				hasHint = true
			default:
				return false
			}
		default:
			return false
		}
	}
	return hasHint
}

func (f *sourceFile) resolveWrapperHandlerArg(
	ownerFn *sitter.Node,
	arg *sitter.Node,
	resolveLocal func(*sitter.Node) *sitter.Node,
	resolveParam func(*sitter.Node) (wrapperArgSource, bool),
	nameSrc wrapperArgSource,
) (wrapperArgSource, int, bool) {
	n := resolveLocal(arg)
	if n == nil {
		return wrapperArgSource{}, 0, false
	}
	// 1. Direct forwarding of wrapper parameter: `server.registerTool(name, cfg, handler)`.
	if src, ok := resolveParam(n); ok {
		return src, 1, true
	}
	// 2. Single-level wrapper call around handler param: `wrapError(handler)` or `wrapError(name, handler)`.
	// Fail closed unless `wrapError` resolves to a non-mutated same-file function whose
	// returned callback passes the same non-risky forwarding validation as Case 3.
	if kind(n) == "call_expression" {
		return f.matchHandlerWrapperCall(ownerFn, n, resolveLocal, resolveParam, nameSrc)
	}
	// 3. Inline forwarding callback: `async (args, extra) => { try { return await handler(args, extra); } catch ... }`.
	if kind(n) == "arrow_function" || kind(n) == "function_expression" {
		return f.matchForwardingCallback(n, resolveParam)
	}
	return wrapperArgSource{}, 0, false
}

func (f *sourceFile) matchHandlerWrapperCall(
	ownerFn *sitter.Node,
	call *sitter.Node,
	resolveLocal func(*sitter.Node) *sitter.Node,
	resolveParam func(*sitter.Node) (wrapperArgSource, bool),
	nameSrc wrapperArgSource,
) (wrapperArgSource, int, bool) {
	if call.ChildByFieldName("optional_chain") != nil {
		return wrapperArgSource{}, 0, false
	}
	var found wrapperArgSource
	foundArgIdx := -1
	argCount := 0
	for a := range children(call.ChildByFieldName("arguments")) {
		if argCount >= maxWrapperCallArgs || kind(a) == "spread_element" {
			return wrapperArgSource{}, 0, false
		}
		ua := unwrapExpr(a)
		if kind(ua) == "call_expression" || kind(ua) == "new_expression" {
			return wrapperArgSource{}, 0, false
		}
		if src, ok := resolveParam(ua); ok {
			if src != nameSrc {
				if foundArgIdx >= 0 {
					return wrapperArgSource{}, 0, false
				}
				found = src
				foundArgIdx = argCount
			}
		} else if f.constString(ua) == nil {
			switch kind(ua) {
			case "number", "true", "false", "null", "undefined", "identifier", "member_expression", "subscript_expression":
			default:
				return wrapperArgSource{}, 0, false
			}
		}
		argCount++
	}
	if foundArgIdx < 0 {
		return wrapperArgSource{}, 0, false
	}

	callee := resolveLocal(call.ChildByFieldName("function"))
	if callee == nil {
		return wrapperArgSource{}, 0, false
	}
	var wrapFn *sitter.Node
	switch {
	case isFunction(callee):
		wrapFn = callee
	case kind(callee) == "identifier":
		if f.importRefs[callee.Id()].file != "" {
			return wrapperArgSource{}, 0, false
		}
		wrapFn = f.nodeFuncNodes[callee.Id()]
		if wrapFn == nil {
			if cv := f.constantValue(callee); isFunction(cv) {
				wrapFn = cv
			}
		}
	default:
		return wrapperArgSource{}, 0, false
	}
	if wrapFn == nil || (ownerFn != nil && wrapFn.Id() == ownerFn.Id()) {
		return wrapperArgSource{}, 0, false
	}
	switch wrapFn.Kind() {
	case "function_declaration", "function_expression", "arrow_function":
	default:
		return wrapperArgSource{}, 0, false
	}
	if f.mutated[wrapFn.Id()] || f.mutatedFns[wrapFn.Id()] {
		return wrapperArgSource{}, 0, false
	}
	if bodyHasRiskyBehavior(f.bodies[wrapFn.Id()]) {
		return wrapperArgSource{}, 0, false
	}

	// Extract wrapFn's formal parameter receiving the handler; reject defaults
	// and destructured patterns.
	var wrapParamName string
	if single := wrapFn.ChildByFieldName("parameter"); single != nil {
		if foundArgIdx != 0 || kind(single) != "identifier" {
			return wrapperArgSource{}, 0, false
		}
		wrapParamName = f.text(single)
	} else if params := wrapFn.ChildByFieldName("parameters"); params != nil {
		idx := 0
		for param := range children(params) {
			pat := param
			if kind(pat) == "required_parameter" || kind(pat) == "optional_parameter" {
				pat = pat.ChildByFieldName("pattern")
			}
			if kind(pat) != "identifier" {
				return wrapperArgSource{}, 0, false
			}
			if idx == foundArgIdx {
				wrapParamName = f.text(pat)
			}
			idx++
		}
		if idx < argCount {
			return wrapperArgSource{}, 0, false
		}
	}
	if wrapParamName == "" {
		return wrapperArgSource{}, 0, false
	}

	wrapBody := wrapFn.ChildByFieldName("body")
	if wrapBody == nil {
		return wrapperArgSource{}, 0, false
	}
	// A telemetry wrapper often aliases the callback once before returning a
	// forwarding closure (`const invoke = callback as ...`).
	wrapAliases := make(map[string]bool)
	var scanAliases func(*sitter.Node, int)
	scanAliases = func(cur *sitter.Node, depth int) {
		if cur == nil || depth > 8 || f.remaining < 0 {
			return
		}
		f.remaining--
		if cur.Id() != wrapFn.Id() && isFunction(cur) {
			return
		}
		if cur.Kind() == "variable_declarator" {
			name := cur.ChildByFieldName("name")
			value := unwrapExpr(cur.ChildByFieldName("value"))
			if kind(name) == "identifier" && kind(value) == "identifier" && f.text(value) == wrapParamName {
				wrapAliases[f.text(name)] = true
			}
		}
		for child := range children(cur) {
			scanAliases(child, depth+1)
		}
	}
	scanAliases(wrapBody, 0)
	var retCb *sitter.Node
	switch kind(wrapBody) {
	case "arrow_function", "function_expression":
		retCb = wrapBody
	case "statement_block":
		retCount := 0
		invalid := false
		var scan func(*sitter.Node, int)
		scan = func(node *sitter.Node, depth int) {
			if node == nil || invalid || depth > maxDepth || f.remaining < 0 {
				return
			}
			f.remaining--
			if node.Id() != wrapBody.Id() && (isFunction(node) || kind(node) == "class" || kind(node) == "class_declaration") {
				if name := node.ChildByFieldName("name"); kind(name) == "identifier" && f.text(name) == wrapParamName {
					invalid = true
					return
				}
				if f.subtreeHasBodyRisk(node, depth) {
					invalid = true
				}
				return
			}
			switch node.Kind() {
			case "return_statement":
				retCount++
				if retCount > 1 || node.Parent() == nil || node.Parent().Id() != wrapBody.Id() {
					invalid = true
					return
				}
				expr := unwrapExpr(first(node))
				if kind(expr) != "arrow_function" && kind(expr) != "function_expression" {
					invalid = true
					return
				}
				retCb = expr
				return
			case "call_expression", "new_expression":
				invalid = true
				return
			case "assignment_expression", "augmented_assignment_expression":
				left := unwrapExpr(node.ChildByFieldName("left"))
				if kind(left) == "identifier" && f.text(left) == wrapParamName {
					invalid = true
					return
				}
			case "update_expression":
				if ua := unwrapExpr(node.ChildByFieldName("argument")); kind(ua) == "identifier" && f.text(ua) == wrapParamName {
					invalid = true
					return
				}
			case "variable_declarator":
				names := make(map[string]bool)
				f.collectPatternNames(node.ChildByFieldName("name"), names, 0)
				if names[wrapParamName] {
					invalid = true
					return
				}
			case "catch_clause":
				names := make(map[string]bool)
				f.collectPatternNames(node.ChildByFieldName("parameter"), names, 0)
				if names[wrapParamName] {
					invalid = true
					return
				}
			}
			for child := range children(node) {
				scan(child, depth+1)
			}
		}
		scan(wrapBody, 0)
		if invalid || retCount != 1 || retCb == nil || f.remaining < 0 {
			return wrapperArgSource{}, 0, false
		}
	default:
		return wrapperArgSource{}, 0, false
	}

	resolveWrapParam := func(node *sitter.Node) (wrapperArgSource, bool) {
		node = unwrapExpr(node)
		if kind(node) == "identifier" && (f.text(node) == wrapParamName || wrapAliases[f.text(node)]) {
			return found, true
		}
		return wrapperArgSource{}, false
	}
	src, pos, ok := f.matchForwardingCallback(retCb, resolveWrapParam)
	return src, pos, ok
}

func bodyHasRiskyBehavior(b *handlerBody) bool {
	if b == nil {
		return false
	}
	if len(b.calls) > 0 || len(b.interfile) > 0 {
		return true
	}
	for _, edge := range b.graph.Edges {
		if len(edge.Args) > 0 || edge.Local == nil || len(edge.Local.Sinks) > 0 || len(edge.Local.Edges) > 0 {
			return true
		}
	}
	return false
}

func (f *sourceFile) subtreeHasBodyRisk(root *sitter.Node, depth int) bool {
	if root == nil || depth > maxDepth || f.remaining < 0 {
		return true
	}
	f.remaining--
	if isFunction(root) {
		if bodyHasRiskyBehavior(f.bodies[root.Id()]) {
			return true
		}
	}
	for child := range children(root) {
		if f.subtreeHasBodyRisk(child, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) matchForwardingCallback(cb *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool)) (wrapperArgSource, int, bool) {
	return f.matchForwardingCallbackMode(cb, resolveParam, false)
}

func (f *sourceFile) matchForwardingCallbackAllowRisk(cb *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool)) (wrapperArgSource, int, bool) {
	return f.matchForwardingCallbackMode(cb, resolveParam, true)
}

func (f *sourceFile) matchForwardingCallbackMode(cb *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool), allowRisk bool) (wrapperArgSource, int, bool) {
	if cb == nil {
		return wrapperArgSource{}, 0, false
	}
	// Never hide a direct sink, interfile sink, helper call edge, or nested-closure sink inside the wrapper callback.
	if !allowRisk && bodyHasRiskyBehavior(f.bodies[cb.Id()]) {
		return wrapperArgSource{}, 0, false
	}
	var p0 string
	p0Rest := false
	shadowed := make(map[string]bool)
	paramFromNode := func(param *sitter.Node, isFirst bool) bool {
		if param == nil {
			return isFirst
		}
		f.collectPatternNames(param, shadowed, 0)
		if !isFirst {
			return true
		}
		pat := param
		if kind(pat) == "required_parameter" || kind(pat) == "optional_parameter" {
			if p := pat.ChildByFieldName("pattern"); p != nil {
				pat = p
			} else if firstChild := first(pat); firstChild != nil {
				pat = firstChild
			}
		}
		if kind(pat) == "assignment_pattern" {
			pat = pat.ChildByFieldName("left")
		}
		if kind(pat) == "rest_pattern" {
			pat = first(pat)
			p0Rest = true
		}
		if kind(pat) != "identifier" {
			return false
		}
		p0 = f.text(pat)
		shadowed[p0] = true
		return true
	}
	if single := cb.ChildByFieldName("parameter"); single != nil {
		if !paramFromNode(single, true) {
			return wrapperArgSource{}, 0, false
		}
	} else if params := cb.ChildByFieldName("parameters"); params != nil {
		idx := 0
		for param := range children(params) {
			if !paramFromNode(param, idx == 0) {
				return wrapperArgSource{}, 0, false
			}
			idx++
		}
	}

	body := cb.ChildByFieldName("body")
	if body == nil {
		return wrapperArgSource{}, 0, false
	}

	// Collect local variable and catch parameter names declared inside cb so shadowed
	// names are not mistaken for outer wrapper parameters or p0.
	var scanShadow func(*sitter.Node, int)
	scanShadow = func(n *sitter.Node, depth int) {
		if n == nil || depth > maxDepth || f.remaining < 0 {
			return
		}
		f.remaining--
		if n.Id() != cb.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
			if name := n.ChildByFieldName("name"); kind(name) == "identifier" {
				shadowed[f.text(name)] = true
			}
			return
		}
		switch n.Kind() {
		case "variable_declarator":
			f.collectPatternNames(n.ChildByFieldName("name"), shadowed, 0)
		case "catch_clause":
			f.collectPatternNames(n.ChildByFieldName("parameter"), shadowed, 0)
		}
		for child := range children(n) {
			scanShadow(child, depth+1)
		}
	}
	scanShadow(body, 0)
	if f.remaining < 0 {
		return wrapperArgSource{}, 0, false
	}

	var foundSrc wrapperArgSource
	foundPos := 0
	found := false
	invalid := false

	var visit func(*sitter.Node, int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || invalid || depth > maxDepth || f.remaining < 0 {
			return
		}
		f.remaining--
		if n.Id() != cb.Id() && (isFunction(n) || kind(n) == "class" || kind(n) == "class_declaration") {
			if f.subtreeHasBodyRisk(n, depth) {
				invalid = true
			}
			return
		}
		switch n.Kind() {
		case "assignment_expression", "augmented_assignment_expression":
			left := unwrapExpr(n.ChildByFieldName("left"))
			if p0 != "" && kind(left) == "identifier" && f.text(left) == p0 {
				invalid = true
				return
			}
		case "call_expression":
			callee := unwrapExpr(n.ChildByFieldName("function"))
			if kind(callee) == "identifier" && shadowed[f.text(callee)] {
				break
			}
			if kind(callee) == "member_expression" {
				if obj := unwrapExpr(callee.ChildByFieldName("object")); kind(obj) == "identifier" && shadowed[f.text(obj)] {
					break
				}
			}
			if src, ok := resolveParam(callee); ok {
				argsNode := n.ChildByFieldName("arguments")
				if kind(argsNode) != "arguments" {
					invalid = true
					return
				}
				pos := 0
				switch {
				case p0 == "":
					pos = 1
				case p0Rest:
					argCount := 0
					matches := 0
					for a := range children(argsNode) {
						argCount++
						if kind(a) != "spread_element" {
							invalid = true
							return
						}
						inner := unwrapExpr(first(a))
						if kind(inner) == "identifier" && f.text(inner) == p0 {
							matches++
						}
					}
					if argCount != 1 || matches != 1 {
						invalid = true
						return
					}
					pos = 1
				default:
					idx := 0
					matches := 0
					for a := range children(argsNode) {
						if kind(a) == "spread_element" {
							invalid = true
							return
						}
						idx++
						ua := unwrapExpr(a)
						if kind(ua) == "identifier" && f.text(ua) == p0 {
							pos = idx
							matches++
							continue
						}
						if kind(ua) == "object" {
							localMatches := 0
							for item := range children(ua) {
								if item.Kind() != "spread_element" {
									continue
								}
								if inner := unwrapExpr(first(item)); kind(inner) == "identifier" && f.text(inner) == p0 {
									localMatches++
								}
							}
							if localMatches > 1 {
								invalid = true
								return
							}
							if localMatches == 1 {
								pos = idx
								matches++
							}
						}
					}
					if matches != 1 {
						invalid = true
						return
					}
				}
				if !found {
					foundSrc, foundPos, found = src, pos, true
				} else if foundSrc != src || foundPos != pos {
					invalid = true
					return
				}
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(body, 0)
	if invalid || !found || f.remaining < 0 {
		return wrapperArgSource{}, 0, false
	}
	return foundSrc, foundPos, true
}

func (f *sourceFile) materializeWrapperExports() {
	for _, name := range slices.Sorted(maps.Keys(f.exportWrapperCandidates)) {
		if f.remaining < 0 {
			return
		}
		cand := f.exportWrapperCandidates[name]
		var exp wrapperExport
		switch {
		case cand.fnNode != nil:
			lw := f.localWrappers[cand.fnNode.Id()]
			if lw == nil {
				continue
			}
			exp = wrapperExport{spec: lw.spec, fnID: lw.fnID}
		case cand.imported.file != "":
			exp = wrapperExport{imported: cand.imported}
		default:
			continue
		}
		if f.wrapperExports == nil {
			f.wrapperExports = make(map[string]wrapperExport)
		}
		f.remaining -= 48 + len(name)
		if f.remaining < 0 {
			return
		}
		f.wrapperExports[name] = exp
	}
}

func (f *sourceFile) runStaged(fn func()) stagedModule {
	savedCounts := maps.Clone(f.counts)
	savedUnnamed := f.unnamed
	savedResIDs := f.resourceIDs
	savedResult := f.result
	savedTargets := f.targets
	savedTargetPositions := f.targetPositions
	savedPendingSchemas := f.pendingSchemas
	savedListings := f.listings
	savedDispatchers := f.dispatchers
	savedResourceTargets := f.resourceTargets
	savedResourceReaders := f.resourceReaders
	savedResourceLists := f.resourceLists
	savedPromptTargets := f.promptTargets
	savedPromptReaders := f.promptReaders
	savedPromptLists := f.promptLists
	savedPendingPromptNames := f.pendingPromptNames
	savedUnresolvedPromptNames := f.unresolvedPromptNames
	savedPendingPromptFields := f.pendingPromptFields
	savedPendingInstructions := f.pendingInstructions
	savedPendingDescs := f.pendingDescs
	savedPendingAnnotations := f.pendingAnnotations
	savedPendingToolNames := f.pendingToolNames
	savedUnresolvedToolNames := f.unresolvedToolNames
	savedPendingListings := f.pendingListings
	savedPendingLoops := f.pendingLoops
	savedBodiesList := f.bodiesList

	f.counts = make(map[string]int)
	f.unnamed = 0
	f.resourceIDs = facts.ResourceIDs{}
	f.result = facts.Result{}
	f.targets = make(map[int]handlerRef)
	f.targetPositions = make(map[int]int)
	f.pendingSchemas = make(map[int]pendingSchema)
	f.listings = make(map[int]dispatchKey)
	f.dispatchers = make(map[serverInstanceKey]handlerRef)
	f.resourceTargets = nil
	f.resourceReaders = make(map[serverInstanceKey]handlerRef)
	f.resourceLists = make(map[serverInstanceKey]bool)
	f.promptTargets = nil
	f.promptReaders = make(map[serverInstanceKey]handlerRef)
	f.promptLists = make(map[serverInstanceKey]bool)
	f.pendingPromptNames = make(map[int]*constExpr)
	f.unresolvedPromptNames = make(map[int]bool)
	f.pendingPromptFields = nil
	f.pendingInstructions = nil
	f.pendingDescs = nil
	f.pendingAnnotations = nil
	f.pendingToolNames = make(map[int]*constExpr)
	f.unresolvedToolNames = make(map[int]bool)
	f.pendingListings = nil
	f.pendingLoops = nil

	fn()

	staged := stagedModule{
		tools:                   f.result.Tools,
		targets:                 f.targets,
		targetPositions:         f.targetPositions,
		pendingSchemas:          f.pendingSchemas,
		listings:                f.listings,
		dispatchers:             f.dispatchers,
		resources:               f.result.Resources,
		resourceTargets:         f.resourceTargets,
		resourceReaders:         f.resourceReaders,
		resourceLists:           f.resourceLists,
		prompts:                 f.result.Prompts,
		promptTargets:           f.promptTargets,
		promptReaders:           f.promptReaders,
		promptLists:             f.promptLists,
		pendingPromptNames:      f.pendingPromptNames,
		unresolvedPromptNames:   f.unresolvedPromptNames,
		pendingPromptFields:     f.pendingPromptFields,
		pendingInstructions:     f.pendingInstructions,
		pendingDescs:            f.pendingDescs,
		pendingAnnotations:      f.pendingAnnotations,
		pendingToolNames:        f.pendingToolNames,
		unresolvedToolNames:     f.unresolvedToolNames,
		pendingListings:         f.pendingListings,
		pendingLoops:            f.pendingLoops,
		unresolvedRegistrations: f.result.UnresolvedRegistrations,
		unresolvedDescriptions:  f.result.UnresolvedDescriptions,
	}

	newBodies := f.bodiesList[len(savedBodiesList):]
	f.counts = savedCounts
	f.unnamed = savedUnnamed
	f.resourceIDs = savedResIDs
	f.result = savedResult
	f.targets = savedTargets
	f.targetPositions = savedTargetPositions
	f.pendingSchemas = savedPendingSchemas
	f.listings = savedListings
	f.dispatchers = savedDispatchers
	f.resourceTargets = savedResourceTargets
	f.resourceReaders = savedResourceReaders
	f.resourceLists = savedResourceLists
	f.promptTargets = savedPromptTargets
	f.promptReaders = savedPromptReaders
	f.promptLists = savedPromptLists
	f.pendingPromptNames = savedPendingPromptNames
	f.unresolvedPromptNames = savedUnresolvedPromptNames
	f.pendingPromptFields = savedPendingPromptFields
	f.pendingInstructions = savedPendingInstructions
	f.pendingDescs = savedPendingDescs
	f.pendingAnnotations = savedPendingAnnotations
	f.pendingToolNames = savedPendingToolNames
	f.unresolvedToolNames = savedUnresolvedToolNames
	f.pendingListings = savedPendingListings
	f.pendingLoops = savedPendingLoops
	savedBodiesList = append(savedBodiesList, newBodies...)
	f.bodiesList = savedBodiesList

	return staged
}

func (f *sourceFile) stageWrapperInnerReg(reg registration) {
	staged := f.runStaged(func() {
		regCopy := reg
		regCopy.deferred = false
		regCopy.gap = reg.deferredGap
		f.extractRegistration(regCopy)
	})
	f.remaining -= 64
	if f.remaining < 0 {
		return
	}
	if f.wrapperInnerRegs == nil {
		f.wrapperInnerRegs = make(map[uint64]wrapperInnerReg)
	}
	f.wrapperInnerRegs[reg.wrapperOwnerFnID] = wrapperInnerReg{
		fnID:         reg.wrapperOwnerFnID,
		deferred:     reg.deferred,
		origin:       reg.origin,
		expectedRole: reg.expectedRole,
		fallbackGap:  reg.fallbackGap,
		site:         *f.location(reg.call),
		staged:       staged,
		escaped:      f.escapedFns[reg.owner.Id()],
	}
}

// resolveCallSiteNode resolves a wrapperArgSource against the live AST arguments
// of a same-file wrapper call. Returns (node, opaque).
func (f *sourceFile) resolveCallSiteNode(args []*sitter.Node, src wrapperArgSource) (*sitter.Node, bool) {
	if src.kind == wrapSrcNone {
		return nil, false
	}
	if src.paramIdx < 0 || src.paramIdx >= len(args) {
		return nil, false
	}
	arg := args[src.paramIdx]
	if src.kind == wrapSrcParam {
		if kind(unwrapExpr(arg)) == "undefined" {
			return nil, false
		}
		return arg, false
	}
	// wrapSrcParamField
	objNode := f.unwrapConstObj(f.constantValue(arg))
	if kind(objNode) != "object" || f.mutated[objNode.Id()] {
		return nil, true
	}
	obj := f.object(objNode)
	val := obj.values[src.field]
	if val == nil {
		return nil, !obj.complete
	}
	if kind(unwrapExpr(val)) == "undefined" {
		return nil, false
	}
	return val, false
}

func (f *sourceFile) resolveCallSiteHandler(n *sitter.Node) handlerRef {
	if n == nil {
		return handlerRef{}
	}
	if ref, ok := f.nodeHandlerRef(n); ok {
		return ref
	}
	if cb := inlineWrapperCallback(n); cb != nil {
		if ref, ok := f.nodeHandlerRef(cb); ok {
			return ref
		}
	}
	return handlerRef{}
}

func (f *sourceFile) expandLocalWrapperCalls() {
	if len(f.localWrapperCalls) == 0 || len(f.localWrappers) == 0 {
		return
	}
	for _, lwc := range f.localWrapperCalls {
		if f.remaining < 0 {
			return
		}
		if lwc.call != nil && f.suppressedWrapperCalls[lwc.call.Id()] {
			continue
		}
		lw := f.localWrappers[lwc.targetFn.Id()]
		if lw == nil {
			continue
		}
		// Reject direct recursion cleanly by marking the wrapper escaped.
		if lwc.owner != nil && lwc.owner.Id() == lwc.targetFn.Id() {
			if f.escapedFns == nil {
				f.escapedFns = make(map[uintptr]bool)
			}
			f.escapedFns[lw.fnNode.Id()] = true
			if inner, ok := f.wrapperInnerRegs[lw.fnID]; ok {
				inner.escaped = true
				f.wrapperInnerRegs[lw.fnID] = inner
			}
			continue
		}
		if f.calledLocalWrappers == nil {
			f.calledLocalWrappers = make(map[uint64]bool)
		}
		f.calledLocalWrappers[lw.fnID] = true

		// Resolve receiver status for this call site.
		concrete := lw.spec.receiverConcrete
		var origin serverOrigin
		fallbackGap := lw.spec.receiverFallback
		if lw.spec.receiverSrc.kind != wrapSrcNone {
			concrete = false
			if lw.spec.receiverSrc.paramIdx < len(lwc.argValues) {
				av := lwc.argValues[lw.spec.receiverSrc.paramIdx]
				if lw.spec.receiverSrc.kind == wrapSrcParam {
					if av.role == server {
						concrete = true
					} else if av.origin.kind != originNone {
						origin = av.origin
					}
				} else if propOrigin, ok := av.objOriginProps[lw.spec.receiverSrc.field]; ok {
					if propOrigin.kind == originConcrete && propOrigin.role == server {
						concrete = true
					} else {
						origin = propOrigin
					}
				}
			}
			if !concrete && origin.kind == originNone {
				if f.sdkLine != 0 {
					f.siteGap(lwc.call, "unresolved_server_receiver")
				} else {
					f.remaining -= 64 + len(f.path)
					f.receiverGaps = append(f.receiverGaps, model.UnresolvedRegistration{
						Path: f.path, Line: int(lwc.call.StartPosition().Row) + 1, Reason: "unresolved_server_receiver",
					})
				}
				continue
			}
		} else if !concrete {
			origin = lw.spec.receiverOrigin
		}

		emit := func() {
			f.extractLocalWrapperCall(lwc, lw)
		}
		if concrete {
			prevGaps := len(f.result.UnresolvedRegistrations)
			emit()
			f.materializedTools = true
			if len(f.result.UnresolvedRegistrations) > prevGaps {
				slices.SortStableFunc(f.result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
					if a.Line != b.Line {
						return cmp.Compare(a.Line, b.Line)
					}
					return cmp.Compare(a.Reason, b.Reason)
				})
			}
		} else {
			staged := f.runStaged(emit)
			f.remaining -= 64
			if f.remaining < 0 {
				return
			}
			f.deferredRegs = append(f.deferredRegs, deferredRegistration{
				regOrder:     len(f.registrations) + len(f.deferredRegs),
				origin:       origin,
				expectedRole: server,
				fallbackGap:  fallbackGap,
				site:         *f.location(lwc.call),
				staged:       staged,
			})
		}
	}
}

func (f *sourceFile) extractLocalWrapperCall(lwc localWrapperCall, lw *localRegWrapper) {
	if lwc.inLoop {
		f.siteGap(lwc.call, "loop_registration")
		return
	}
	if lwc.hasSpread {
		f.siteGap(lwc.call, "spread_arguments")
		return
	}
	if lwc.tooManyArgs {
		f.siteGap(lwc.call, "ambiguous_overload")
		return
	}
	var callArgs []*sitter.Node
	for arg := range children(lwc.call.ChildByFieldName("arguments")) {
		callArgs = append(callArgs, arg)
	}
	spec := lw.spec

	nameNode, _ := f.resolveCallSiteNode(callArgs, spec.nameSrc)
	tool := f.newToolExpr(lwc.call, nameNode, f.constString(nameNode))
	serverInstance := serverInstanceKey{}
	if spec.receiverSrc.kind != wrapSrcNone && spec.receiverSrc.paramIdx < len(lwc.argValues) {
		av := lwc.argValues[spec.receiverSrc.paramIdx]
		if av.role == server || av.instance != (serverInstanceKey{}) {
			serverInstance = av.instance
		}
	}
	tool.ServerID = tsServerGroupID(serverInstance, f.path)
	toolIdx := len(f.result.Tools)

	handlerNode, _ := f.resolveCallSiteNode(callArgs, spec.handlerSrc)
	f.targets[toolIdx] = f.resolveCallSiteHandler(handlerNode)
	if spec.handlerPos > 1 {
		if f.targetPositions == nil {
			f.targetPositions = make(map[int]int)
		}
		f.targetPositions[toolIdx] = spec.handlerPos
	}

	switch spec.method {
	case "registerTool":
		if spec.configWholeSrc.kind != wrapSrcNone {
			cfgNode, cfgOpaque := f.resolveCallSiteNode(callArgs, spec.configWholeSrc)
			if len(spec.configWholeExcluded) == 0 {
				if cfgOpaque {
					f.readConfig(&tool, fields{}, "inputSchema", false)
				} else if cfgNode != nil {
					f.readConfig(&tool, f.object(f.constantValue(cfgNode)), "inputSchema", false)
				}
			} else if cfgOpaque || cfgNode != nil {
				excluded := func(k string) bool { return slices.Contains(spec.configWholeExcluded, k) }
				var cfg fields
				if !cfgOpaque {
					cfg = f.object(f.constantValue(cfgNode))
				}
				incomplete := cfgOpaque || !cfg.complete
				if !excluded("description") {
					tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, "description", cfg.values["description"], incomplete)
				} else {
					tool.DescriptionResolved = true
				}
				if !excluded("title") {
					title, known := f.description(&tool, "title", cfg.values["title"], incomplete)
					tool.DeclaredTitle, tool.TitleOpaque = title, !known
				}
				if !excluded("annotations") {
					f.annotations(&tool, cfg.values["annotations"], incomplete)
				}
				if !excluded("inputSchema") && (incomplete || cfg.values["inputSchema"] != nil) {
					f.schema(&tool, cfg.values["inputSchema"])
				}
				if !excluded("outputSchema") && cfg.values["outputSchema"] != nil {
					tool.RawOutputSchema = f.captureRawJSONSchema(cfg.values["outputSchema"])
				}
			}
		} else {
			// Description
			if spec.hasDesc {
				if spec.descSrc.kind != wrapSrcNone {
					descNode, opaque := f.resolveCallSiteNode(callArgs, spec.descSrc)
					if (descNode == nil || kind(unwrapExpr(descNode)) == "null") && !opaque && spec.descDefault != nil {
						s := *spec.descDefault
						tool.DeclaredDescription = &s
						tool.DescriptionResolved = true
					} else {
						tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, "description", descNode, opaque)
					}
				} else if lw.staticDescNode != nil {
					tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, "description", lw.staticDescNode, false)
				}
			}
			// Title
			if spec.hasTitle {
				if spec.titleSrc.kind != wrapSrcNone {
					titleNode, opaque := f.resolveCallSiteNode(callArgs, spec.titleSrc)
					if (titleNode == nil || kind(unwrapExpr(titleNode)) == "null") && !opaque && spec.titleDefault != nil {
						s := *spec.titleDefault
						tool.DeclaredTitle = &s
						tool.TitleOpaque = false
					} else {
						title, known := f.description(&tool, "title", titleNode, opaque)
						tool.DeclaredTitle, tool.TitleOpaque = title, !known
					}
				} else if lw.staticTitleNode != nil {
					title, known := f.description(&tool, "title", lw.staticTitleNode, false)
					tool.DeclaredTitle, tool.TitleOpaque = title, !known
				}
			}
			// Annotations
			if spec.hasAnn {
				if spec.annSrc.kind != wrapSrcNone {
					annNode, opaque := f.resolveCallSiteNode(callArgs, spec.annSrc)
					f.annotations(&tool, annNode, opaque)
				} else if lw.staticAnnNode != nil {
					f.annotations(&tool, lw.staticAnnNode, false)
				}
			}
			// Input schema
			if spec.hasSchema {
				if spec.schemaSrc.kind != wrapSrcNone {
					schemaNode, opaque := f.resolveCallSiteNode(callArgs, spec.schemaSrc)
					if schemaNode != nil {
						f.schema(&tool, schemaNode)
					} else if opaque {
						tool.ParametersIncomplete = true
						f.gap(&tool, "unresolved_input_schema")
					}
				} else if lw.staticSchemaNode != nil {
					f.schema(&tool, lw.staticSchemaNode)
				}
			}
		}
		if spec.hasOutputSchema {
			if spec.outputSchemaSrc.kind != wrapSrcNone {
				outputNode, _ := f.resolveCallSiteNode(callArgs, spec.outputSchemaSrc)
				if outputNode != nil && len(tool.RawOutputSchema) == 0 {
					tool.RawOutputSchema = f.captureRawJSONSchema(outputNode)
				}
			} else if len(spec.staticOutputSchema) > 0 {
				tool.RawOutputSchema = slices.Clone(spec.staticOutputSchema)
			}
		}

	case "tool":
		var midNodes []*sitter.Node
		opaqueMid := false
		for i, mid := range spec.toolMidArgs {
			if mid.kind == wrapMidParam {
				n, opaque := f.resolveCallSiteNode(callArgs, mid.src)
				if opaque {
					opaqueMid = true
					break
				}
				if n != nil {
					midNodes = append(midNodes, n)
				}
			} else if i < len(lw.toolStaticMids) && lw.toolStaticMids[i] != nil {
				midNodes = append(midNodes, lw.toolStaticMids[i])
			}
		}
		if opaqueMid {
			f.ambiguous(&tool, true)
		} else {
			f.overload(&tool, midNodes)
		}
	}

	f.result.Tools = append(f.result.Tools, tool)
}

func (f *sourceFile) materializeImportedWrapperCalls() {
	if len(f.importedWrapperCallNodes) == 0 {
		return
	}
	for _, iwc := range f.importedWrapperCallNodes {
		if f.remaining < 0 {
			return
		}
		f.remaining -= 16
		entry := importedWrapperCall{
			ref:         iwc.ref,
			site:        *f.location(iwc.call),
			inLoop:      iwc.inLoop,
			hasSpread:   iwc.hasSpread,
			tooManyArgs: iwc.tooManyArgs,
		}
		if !iwc.inLoop {
			idx := 0
			for arg := range children(iwc.call.ChildByFieldName("arguments")) {
				if kind(arg) == "spread_element" || idx >= len(iwc.argValues) || f.remaining < 0 {
					break
				}
				entry.args = append(entry.args, f.summarizeWrapperCallArg(arg, iwc.argValues[idx], 2))
				idx++
			}
		}
		f.importedWrapperCalls = append(f.importedWrapperCalls, entry)
	}
}

func (f *sourceFile) summarizeWrapperCallArg(n *sitter.Node, vb wrapperCallArgBinding, fieldDepth int) *wrapperCallArg {
	f.remaining -= 16
	a := &wrapperCallArg{
		role:     vb.role,
		instance: vb.instance,
		origin:   vb.origin,
	}
	if f.remaining < 0 {
		return a
	}
	u := unwrapExpr(n)
	if u == nil || kind(u) == "undefined" {
		a.isUndefined = true
		return a
	}
	if kind(u) == "null" {
		a.isNull = true
		return a
	}
	if s := f.constString(n); s != nil {
		a.constStr = s
		a.isStringLike = true
	} else {
		ck := kind(f.constantValue(n))
		if ck == "string" || ck == "template_string" {
			a.isStringLike = true
		}
		if ce := f.buildConstExpr(n, constTrail{}, 0, false); ce != nil {
			a.constExpr = ce
		}
	}
	if hr := f.resolveCallSiteHandler(n); hr.body != nil || hr.imported.file != "" {
		a.hasHandler = true
		a.handler = hr
	}
	// Only attempt schema/object/annotation summaries on non-primitive, non-function expressions.
	if !a.isStringLike && !isFunction(u) {
		switch u.Kind() {
		case "number", "true", "false", "null":
		default:
			if se := f.buildSchemaExpr(n, constTrail{}, 0, false); se != nil && (se.hasImport() || isValidToolSchemaKind(se.summary.kind)) {
				a.schemaExpr = se
			}
			objNode := f.unwrapConstObj(f.constantValue(n))
			if kind(objNode) == "object" && !f.mutated[objNode.Id()] {
				a.isObjectLit = true
				obj := f.object(objNode)
				a.fieldsComplete = obj.complete
				a.isEmptyObject = obj.complete && len(obj.values) == 0
				a.annotations = f.summarizeAnnotations(objNode)
				a.annIsOnlyHints = isHintsOnlyObject(f, objNode)
				if len(obj.values) > 0 {
					if fieldDepth > 0 && len(obj.values) <= 32 {
						a.fields = make(map[string]*wrapperCallArg, len(obj.values))
						for _, k := range slices.Sorted(maps.Keys(obj.values)) {
							if f.remaining < 0 {
								a.fieldsComplete = false
								break
							}
							var propVB wrapperCallArgBinding
							if po, ok := vb.objOriginProps[k]; ok {
								propVB.origin = po
								if po.kind == originConcrete {
									propVB.role = po.role
									propVB.instance = po.instance
								}
							}
							field := f.summarizeWrapperCallArg(obj.values[k], propVB, fieldDepth-1)
							if k == "outputSchema" {
								field.rawOutputSchema = f.captureRawJSONSchema(obj.values[k])
							}
							a.fields[k] = field
						}
					} else {
						// Fail closed whenever an object literal's properties were not summarized.
						a.fieldsComplete = false
					}
				}
			}
		}
	}
	return a
}

type wrapperKey struct {
	file string
	fnID uint64
}

func resolveWrapperExport(index moduleIndex, ref importRef, stack []importRef, budget *int) (*moduleSummary, wrapperExport) {
	*budget -= 16
	if *budget < 0 {
		return nil, wrapperExport{}
	}
	mod := index[ref.file]
	if mod == nil || len(stack) >= maxPropDepth+1 || slices.Contains(stack, ref) {
		return nil, wrapperExport{}
	}
	next := make([]importRef, len(stack)+1)
	copy(next, stack)
	next[len(stack)] = ref
	if exp, ok := mod.wrapperExports[ref.name]; ok {
		if exp.imported.file != "" {
			return resolveWrapperExport(index, exp.imported, next, budget)
		}
		if exp.spec != nil {
			return mod, exp
		}
		return nil, wrapperExport{}
	}
	if ref.name == "default" || ref.name == "" {
		return nil, wrapperExport{}
	}
	var foundMod *moduleSummary
	var foundExp wrapperExport
	for _, star := range mod.stars {
		sm, se := resolveWrapperExport(index, importRef{file: star, name: ref.name}, next, budget)
		if *budget < 0 {
			return nil, wrapperExport{}
		}
		if sm != nil {
			if foundMod != nil {
				return nil, wrapperExport{}
			}
			foundMod, foundExp = sm, se
		}
	}
	return foundMod, foundExp
}

func markAllModuleWrappersEscaped(index moduleIndex, file string, depth int, seen map[string]bool, budget *int, escaped map[wrapperKey]bool) {
	if depth > maxPropDepth || seen[file] || *budget < 0 {
		return
	}
	*budget -= 16
	if *budget < 0 {
		return
	}
	seen[file] = true
	mod := index[file]
	if mod == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(mod.wrapperExports)) {
		exp := mod.wrapperExports[name]
		if exp.spec != nil {
			escaped[wrapperKey{file: file, fnID: exp.fnID}] = true
		} else if exp.imported.file != "" {
			if tmod, texp := resolveWrapperExport(index, exp.imported, nil, budget); tmod != nil && texp.spec != nil {
				escaped[wrapperKey{file: tmod.path, fnID: texp.fnID}] = true
			}
		}
	}
	for _, star := range mod.stars {
		markAllModuleWrappersEscaped(index, star, depth+1, seen, budget, escaped)
	}
}

func resolveCrossFileWrapperCalls(files []string, index moduleIndex, hasSDK bool) {
	called := make(map[wrapperKey]bool)
	escaped := make(map[wrapperKey]bool)

	// Seed same-file call and escape observations.
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		for fnID := range mod.calledLocalWrappers {
			called[wrapperKey{file: file, fnID: fnID}] = true
		}
		for fnID, inner := range mod.wrapperInnerRegs {
			if inner.escaped {
				escaped[wrapperKey{file: file, fnID: fnID}] = true
			}
		}
	}

	// Propagate cross-file wrapper escapes.
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		for _, ref := range slices.SortedFunc(maps.Keys(mod.escapedImportWrappers), func(a, b importRef) int {
			if a.file != b.file {
				return cmp.Compare(a.file, b.file)
			}
			return cmp.Compare(a.name, b.name)
		}) {
			if ref.name == "*" {
				markAllModuleWrappersEscaped(index, ref.file, 0, make(map[string]bool), &mod.remaining, escaped)
				continue
			}
			tmod, exp := resolveWrapperExport(index, ref, nil, &mod.remaining)
			if tmod != nil && exp.spec != nil {
				escaped[wrapperKey{file: tmod.path, fnID: exp.fnID}] = true
			}
		}
	}

	// Expand cross-file wrapper calls.
	for _, file := range files {
		mod := index[file]
		if mod == nil {
			continue
		}
		addedGap := false
		for _, iwc := range mod.importedWrapperCalls {
			if mod.remaining < 0 {
				break
			}
			tmod, exp := resolveWrapperExport(index, iwc.ref, nil, &mod.remaining)
			if tmod == nil || exp.spec == nil {
				continue
			}
			spec := exp.spec
			called[wrapperKey{file: tmod.path, fnID: exp.fnID}] = true

			concrete := spec.receiverConcrete
			var origin serverOrigin
			originFile := spec.receiverOriginFile
			fallbackGap := spec.receiverFallback
			if !hasSDK && fallbackGap == "unresolved_server_receiver" {
				fallbackGap = ""
			}
			if spec.receiverSrc.kind != wrapSrcNone {
				concrete = false
				originFile = ""
				arg, _ := resolveImportedWrapperArg(iwc.args, spec.receiverSrc)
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
							Path: iwc.site.Path, Line: iwc.site.StartLine, Reason: "unresolved_server_receiver",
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
					site:         iwc.site,
					staged:       st,
				})
			}
		}
		if addedGap {
			slices.SortStableFunc(mod.result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
				if a.Line != b.Line {
					return cmp.Compare(a.Line, b.Line)
				}
				return cmp.Compare(a.Reason, b.Reason)
			})
		}
	}

	// Resolve factory-returned object-property wrapper calls before finalizing
	// staged inner registrations so bound table methods suppress placeholders.
	processWrapperPropertyCalls(files, index, called, hasSDK)
	propagateWrapperTables(files, index, hasSDK, called)

	// Finalize each wrapper's staged inner registration.
	for _, file := range files {
		mod := index[file]
		if mod == nil || len(mod.wrapperInnerRegs) == 0 {
			continue
		}
		addedGap := false
		for _, fnID := range slices.Sorted(maps.Keys(mod.wrapperInnerRegs)) {
			inner := mod.wrapperInnerRegs[fnID]
			key := wrapperKey{file: file, fnID: fnID}
			if called[key] {
				if escaped[key] {
					// Keep extracted concrete tools from direct call sites, while failing
					// closed with an unresolved gap for the escaped wrapper reference.
					if inner.deferred {
						gapStaged := stagedModule{
							unresolvedRegistrations: []model.UnresolvedRegistration{{
								Path: inner.site.Path, Line: inner.site.StartLine, Reason: "computed_name",
							}},
						}
						mod.deferredRegs = append(mod.deferredRegs, deferredRegistration{
							regOrder:     len(mod.deferredRegs),
							origin:       inner.origin,
							expectedRole: inner.expectedRole,
							fallbackGap:  inner.fallbackGap,
							site:         inner.site,
							staged:       gapStaged,
						})
					} else {
						mod.remaining -= 64 + len(mod.path)
						mod.result.UnresolvedRegistrations = append(mod.result.UnresolvedRegistrations, model.UnresolvedRegistration{
							Path: inner.site.Path, Line: inner.site.StartLine, Reason: "computed_name",
						})
						addedGap = true
					}
				}
				// Wrapper was called directly and did not escape: suppress bogus inner registration.
				continue
			}
			// Wrapper was never called directly: preserve normal inner registration behavior.
			if inner.deferred {
				mod.deferredRegs = append(mod.deferredRegs, deferredRegistration{
					regOrder:     len(mod.deferredRegs),
					origin:       inner.origin,
					expectedRole: inner.expectedRole,
					fallbackGap:  inner.fallbackGap,
					site:         inner.site,
					staged:       inner.staged,
				})
			} else {
				mod.commitStaged(inner.staged, serverInstanceKey{}, false, inner.site)
				addedGap = true
			}
		}
		if addedGap {
			slices.SortStableFunc(mod.result.UnresolvedRegistrations, func(a, b model.UnresolvedRegistration) int {
				if a.Line != b.Line {
					return cmp.Compare(a.Line, b.Line)
				}
				return cmp.Compare(a.Reason, b.Reason)
			})
		}
	}
}

func resolveImportedWrapperArg(args []*wrapperCallArg, src wrapperArgSource) (*wrapperCallArg, bool) {
	if src.kind == wrapSrcNone || src.paramIdx < 0 || src.paramIdx >= len(args) {
		return nil, false
	}
	arg := args[src.paramIdx]
	if arg == nil {
		return nil, false
	}
	if src.kind == wrapSrcParam {
		if arg.isUndefined {
			return nil, false
		}
		return arg, false
	}
	if !arg.isObjectLit {
		return nil, true
	}
	field, ok := arg.fields[src.field]
	if !ok || field == nil {
		return nil, !arg.fieldsComplete
	}
	if field.isUndefined {
		return nil, false
	}
	return field, false
}

func (m *moduleSummary) stageImportedWrapperCall(iwc importedWrapperCall, spec *regWrapperSpec) stagedModule {
	tmp := &moduleSummary{
		path:                m.path,
		lang:                m.lang,
		remaining:           m.remaining,
		targets:             make(map[int]handlerRef),
		targetPositions:     make(map[int]int),
		pendingSchemas:      make(map[int]pendingSchema),
		pendingToolNames:    make(map[int]*constExpr),
		unresolvedToolNames: make(map[int]bool),
	}
	tmp.materializeImportedWrapperCall(iwc, spec)
	m.remaining = tmp.remaining
	return stagedModule{
		tools:                   tmp.result.Tools,
		targets:                 tmp.targets,
		targetPositions:         tmp.targetPositions,
		pendingSchemas:          tmp.pendingSchemas,
		pendingDescs:            tmp.pendingDescs,
		pendingAnnotations:      tmp.pendingAnnotations,
		pendingToolNames:        tmp.pendingToolNames,
		unresolvedToolNames:     tmp.unresolvedToolNames,
		unresolvedRegistrations: tmp.result.UnresolvedRegistrations,
		unresolvedDescriptions:  tmp.result.UnresolvedDescriptions,
	}
}

func (m *moduleSummary) materializeImportedWrapperCall(iwc importedWrapperCall, spec *regWrapperSpec) {
	if m.remaining < 0 {
		return
	}
	if iwc.inLoop {
		m.remaining -= 64 + len(iwc.site.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: iwc.site.Path, Line: iwc.site.StartLine, Reason: "loop_registration",
		})
		return
	}
	if iwc.hasSpread {
		m.remaining -= 64 + len(iwc.site.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: iwc.site.Path, Line: iwc.site.StartLine, Reason: "spread_arguments",
		})
		return
	}
	if iwc.tooManyArgs {
		m.remaining -= 64 + len(iwc.site.Path)
		m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
			Path: iwc.site.Path, Line: iwc.site.StartLine, Reason: "ambiguous_overload",
		})
		return
	}

	site := iwc.site
	toolIdx := len(m.result.Tools)
	t := model.ToolFact{
		DeclarationLocation: &site,
		SourceLocation:      &site,
		DescriptionResolved: true,
	}
	serverInstance := serverInstanceKey{}
	if spec.receiverSrc.kind != wrapSrcNone {
		if arg, _ := resolveImportedWrapperArg(iwc.args, spec.receiverSrc); arg != nil {
			if arg.role == server || arg.instance != (serverInstanceKey{}) {
				serverInstance = arg.instance
			}
		}
	} else if spec.receiverOrigin.kind == originConcrete {
		serverInstance = spec.receiverOrigin.instance
	}
	t.ServerID = tsServerGroupID(serverInstance, m.path)

	nameArg, _ := resolveImportedWrapperArg(iwc.args, spec.nameSrc)
	var namePtr *string
	switch {
	case nameArg != nil && nameArg.constStr != nil:
		s := *nameArg.constStr
		t.Name = s
		namePtr = &s
	case nameArg != nil && nameArg.constExpr != nil:
		if m.pendingToolNames == nil {
			m.pendingToolNames = make(map[int]*constExpr)
		}
		m.pendingToolNames[toolIdx] = nameArg.constExpr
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
	t.ToolID = model.ToolIDForLanguage(m.lang, m.path, namePtr, toolIdx+1)
	m.remaining -= 256 + len(t.ToolID)

	handlerArg, _ := resolveImportedWrapperArg(iwc.args, spec.handlerSrc)
	if m.targets == nil {
		m.targets = make(map[int]handlerRef)
	}
	if handlerArg != nil && handlerArg.hasHandler {
		m.targets[toolIdx] = handlerArg.handler
	} else {
		m.targets[toolIdx] = handlerRef{}
	}
	if spec.handlerPos > 1 {
		if m.targetPositions == nil {
			m.targetPositions = make(map[int]int)
		}
		m.targetPositions[toolIdx] = spec.handlerPos
	}

	applyDescArg := func(field string, arg *wrapperCallArg, opaque bool, defVal *string) {
		switch {
		case arg != nil && arg.constStr != nil:
			s := *arg.constStr
			if field == "description" {
				t.DeclaredDescription = &s
				t.DescriptionResolved = true
			} else {
				t.DeclaredTitle = &s
				t.TitleOpaque = false
			}
		case arg != nil && arg.constExpr != nil:
			if field == "description" {
				t.DescriptionResolved = false
			} else {
				t.TitleOpaque = true
			}
			m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: field, expr: arg.constExpr})
		case (arg == nil || arg.isNull) && !opaque && defVal != nil:
			s := *defVal
			if field == "description" {
				t.DeclaredDescription = &s
				t.DescriptionResolved = true
			} else {
				t.DeclaredTitle = &s
				t.TitleOpaque = false
			}
		case opaque || arg != nil:
			if field == "description" {
				t.DescriptionResolved = false
			} else {
				t.TitleOpaque = true
			}
			m.remaining -= 64 + len(t.ToolID) + len(field)
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: field,
			})
		}
	}

	applyAnnSummary := func(ann *annotationSummary, opaque bool) {
		if opaque || ann == nil {
			if opaque {
				t.AnnotationTitleOpaque = true
				for _, field := range []string{"annotation:title", "annotation:readOnlyHint", "annotation:destructiveHint", "annotation:openWorldHint"} {
					m.remaining -= 64 + len(t.ToolID) + len(field)
					m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
						ToolID: t.ToolID, Field: field,
					})
				}
			}
			return
		}
		if ann.ref.file != "" {
			m.pendingAnnotations = append(m.pendingAnnotations, pendingAnnotation{toolIdx: toolIdx, ref: ann.ref})
			return
		}
		t.Annotations = ann.annotations
		t.AnnotationTitleOpaque = ann.titleOpaque
		if ann.titleExpr != nil {
			t.AnnotationTitleOpaque = true
			m.pendingDescs = append(m.pendingDescs, pendingDesc{toolIdx: toolIdx, field: "annotation:title", expr: ann.titleExpr})
		}
		for _, field := range ann.unresolved {
			m.remaining -= 64 + len(t.ToolID) + len(field)
			m.result.UnresolvedDescriptions = append(m.result.UnresolvedDescriptions, model.UnresolvedDescription{
				ToolID: t.ToolID, Field: field,
			})
		}
	}

	applySchemaExpr := func(se *schemaExpr) {
		if se != nil {
			if m.pendingSchemas == nil {
				m.pendingSchemas = make(map[int]pendingSchema)
			}
			m.pendingSchemas[toolIdx] = pendingSchema{expr: se, mode: pendingDirect}
		} else {
			t.ParametersIncomplete = true
			m.remaining -= 64 + len(site.Path)
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, model.UnresolvedRegistration{
				Path: site.Path, Line: site.StartLine, Reason: "unresolved_input_schema",
			})
		}
	}

	switch spec.method {
	case "registerTool":
		if spec.configWholeSrc.kind != wrapSrcNone {
			excluded := func(k string) bool { return slices.Contains(spec.configWholeExcluded, k) }
			cfgArg, cfgOpaque := resolveImportedWrapperArg(iwc.args, spec.configWholeSrc)
			if cfgOpaque || (cfgArg != nil && !cfgArg.isObjectLit) {
				if !excluded("description") {
					applyDescArg("description", nil, true, nil)
				} else {
					t.DescriptionResolved = true
				}
				if !excluded("title") {
					applyDescArg("title", nil, true, nil)
				}
				if !excluded("annotations") {
					applyAnnSummary(nil, true)
				}
				if !excluded("inputSchema") {
					applySchemaExpr(nil)
				}
			} else if cfgArg != nil {
				incomplete := !cfgArg.fieldsComplete
				if !excluded("description") {
					applyDescArg("description", cfgArg.fields["description"], incomplete, nil)
				} else {
					t.DescriptionResolved = true
				}
				if !excluded("title") {
					applyDescArg("title", cfgArg.fields["title"], incomplete, nil)
				}
				if !excluded("annotations") {
					if annField := cfgArg.fields["annotations"]; annField != nil {
						applyAnnSummary(annField.annotations, !annField.isObjectLit)
					} else if incomplete {
						applyAnnSummary(nil, true)
					}
				}
				if !excluded("inputSchema") {
					if schemaField := cfgArg.fields["inputSchema"]; schemaField != nil {
						applySchemaExpr(schemaField.schemaExpr)
					} else if incomplete {
						applySchemaExpr(nil)
					}
				}
				if !excluded("outputSchema") {
					if outputField := cfgArg.fields["outputSchema"]; outputField != nil && len(outputField.rawOutputSchema) > 0 {
						t.RawOutputSchema = slices.Clone(outputField.rawOutputSchema)
					}
				}
			}
		} else {
			if spec.hasDesc {
				if spec.descSrc.kind != wrapSrcNone {
					arg, opaque := resolveImportedWrapperArg(iwc.args, spec.descSrc)
					applyDescArg("description", arg, opaque, spec.descDefault)
				} else if spec.staticDesc != nil {
					s := *spec.staticDesc
					t.DeclaredDescription = &s
					t.DescriptionResolved = true
				}
			}
			if spec.hasTitle {
				if spec.titleSrc.kind != wrapSrcNone {
					arg, opaque := resolveImportedWrapperArg(iwc.args, spec.titleSrc)
					applyDescArg("title", arg, opaque, spec.titleDefault)
				} else if spec.staticTitle != nil {
					s := *spec.staticTitle
					t.DeclaredTitle = &s
				}
			}
			if spec.hasAnn {
				if spec.annSrc.kind != wrapSrcNone {
					arg, opaque := resolveImportedWrapperArg(iwc.args, spec.annSrc)
					if arg != nil {
						applyAnnSummary(arg.annotations, !arg.isObjectLit)
					} else if opaque {
						applyAnnSummary(nil, true)
					}
				} else if spec.staticAnn != nil {
					applyAnnSummary(spec.staticAnn, false)
				}
			}
			if spec.hasSchema {
				if spec.schemaSrc.kind != wrapSrcNone {
					arg, opaque := resolveImportedWrapperArg(iwc.args, spec.schemaSrc)
					if arg != nil {
						applySchemaExpr(arg.schemaExpr)
					} else if opaque {
						applySchemaExpr(nil)
					}
				} else if spec.staticSchema != nil {
					applySchemaExpr(spec.staticSchema)
				}
			}
		}
		if spec.hasOutputSchema {
			if spec.outputSchemaSrc.kind != wrapSrcNone {
				arg, _ := resolveImportedWrapperArg(iwc.args, spec.outputSchemaSrc)
				if arg != nil && len(arg.rawOutputSchema) > 0 && len(t.RawOutputSchema) == 0 {
					t.RawOutputSchema = slices.Clone(arg.rawOutputSchema)
				}
			} else if len(spec.staticOutputSchema) > 0 {
				t.RawOutputSchema = slices.Clone(spec.staticOutputSchema)
			}
		}

	case "tool":
		var mids []*wrapperCallArg
		opaqueMid := false
		for _, mid := range spec.toolMidArgs {
			switch mid.kind {
			case wrapMidParam:
				arg, opaque := resolveImportedWrapperArg(iwc.args, mid.src)
				if opaque {
					opaqueMid = true
					break
				}
				if arg != nil {
					mids = append(mids, arg)
				}
			case wrapMidStaticString:
				s := mid.staticStr
				mids = append(mids, &wrapperCallArg{isStringLike: true, constStr: &s})
			case wrapMidStaticSchema:
				mids = append(mids, &wrapperCallArg{schemaExpr: mid.schema})
			case wrapMidStaticAnn:
				mids = append(mids, &wrapperCallArg{isObjectLit: true, annotations: mid.ann, annIsOnlyHints: true})
			}
		}
		if opaqueMid {
			m.ambiguousTool(&t, true)
		} else {
			m.applyImportedToolOverload(&t, toolIdx, mids, applyDescArg, applyAnnSummary, applySchemaExpr)
		}
	}

	m.result.Tools = append(m.result.Tools, t)
}

func (m *moduleSummary) applyImportedToolOverload(
	t *model.ToolFact,
	toolIdx int,
	args []*wrapperCallArg,
	applyDesc func(field string, arg *wrapperCallArg, opaque bool, defVal *string),
	applyAnn func(ann *annotationSummary, opaque bool),
	applySchema func(se *schemaExpr),
) {
	hasDesc := len(args) > 0 && (len(args) == 3 || args[0].isStringLike)
	if hasDesc {
		applyDesc("description", args[0], false, nil)
		args = args[1:]
	}
	switch len(args) {
	case 0:
		return
	case 2:
		a0, a1 := args[0], args[1]
		var descExpr *constExpr
		if !hasDesc && a0.constExpr != nil && (a0.constExpr.kind == constExprImport || a0.constExpr.kind == constExprMember || a0.constExpr.kind == constExprTemplate) {
			descExpr = a0.constExpr
		}
		if (a0.schemaExpr != nil && a0.schemaExpr.hasImport()) || descExpr != nil {
			if hasDesc {
				applyAnn(a1.annotations, !a1.isObjectLit)
				applySchema(a0.schemaExpr)
			} else {
				if m.pendingSchemas == nil {
					m.pendingSchemas = make(map[int]pendingSchema)
				}
				m.pendingSchemas[toolIdx] = pendingSchema{
					expr:        a0.schemaExpr,
					descExpr:    descExpr,
					secondExpr:  a1.schemaExpr,
					mode:        pendingOverloadTwo,
					annotations: a1.annotations,
				}
			}
			return
		}
		if isUsableOverloadSchema(a0.schemaExpr) {
			applySchema(a0.schemaExpr)
			applyAnn(a1.annotations, !a1.isObjectLit)
			return
		}
		if !hasDesc {
			m.ambiguousTool(t, true)
			return
		}
		applySchema(nil)
		applyAnn(a1.annotations, !a1.isObjectLit)
	case 1:
		a0 := args[0]
		var descExpr *constExpr
		if !hasDesc && a0.constExpr != nil && (a0.constExpr.kind == constExprImport || a0.constExpr.kind == constExprMember || a0.constExpr.kind == constExprTemplate) {
			descExpr = a0.constExpr
		}
		if (a0.schemaExpr != nil && a0.schemaExpr.hasImport()) || descExpr != nil {
			if m.pendingSchemas == nil {
				m.pendingSchemas = make(map[int]pendingSchema)
			}
			m.pendingSchemas[toolIdx] = pendingSchema{
				expr:        a0.schemaExpr,
				descExpr:    descExpr,
				mode:        pendingOverloadOne,
				mayDescribe: !hasDesc && !a0.isObjectLit,
			}
			return
		}
		switch {
		case a0.annIsOnlyHints:
			applyAnn(a0.annotations, false)
		case a0.isEmptyObject:
		case isUsableOverloadSchema(a0.schemaExpr):
			applySchema(a0.schemaExpr)
		default:
			m.ambiguousTool(t, !hasDesc && !a0.isObjectLit)
		}
	default:
		m.ambiguousTool(t, !hasDesc)
	}
}

func isUsableOverloadSchema(se *schemaExpr) bool {
	if se == nil {
		return false
	}
	if se.hasImport() {
		return true
	}
	if se.summary.kind == schemaRawShape && len(se.summary.params) == 0 && !se.summary.complete {
		return false
	}
	return isValidToolSchemaKind(se.summary.kind)
}

func (f *sourceFile) scanWrapperHelperDestructure(
	body *sitter.Node,
	callStartByte uint,
	resolveParam func(*sitter.Node) (wrapperArgSource, bool),
	aliases map[string]wrapperArgSource,
	paramNames map[string]bool,
	badNames map[string]bool,
) {
	if body == nil || kind(body) != "statement_block" || f.remaining < 0 {
		return
	}
	stmts := 0
	for stmt := range children(body) {
		stmts++
		if stmts > maxWrapperBodyStmts {
			return
		}
		if callStartByte > 0 && stmt.EndByte() > callStartByte {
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
			callNode := unwrapExpr(rawVal)
			if kind(nameNode) != "object_pattern" || kind(callNode) != "call_expression" ||
				f.mutated[rawVal.Id()] || f.mutated[callNode.Id()] {
				continue
			}
			callee := unwrapExpr(callNode.ChildByFieldName("function"))
			if kind(callee) != "identifier" {
				continue
			}
			helperOK := false
			if ref, ok := f.importRefs[callee.Id()]; ok && ref.file != "" && ref.name != "" && ref.name != "*" {
				if _, exists := f.modules[ref.file]; exists && !f.sinkFiles[ref.file] {
					helperOK = true
				}
			} else if fn := f.nodeFuncNodes[callee.Id()]; fn != nil &&
				!f.mutatedFns[fn.Id()] && !f.mutated[fn.Id()] && !f.subtreeHasBodyRisk(fn, 0) {
				helperOK = true
			}
			if !helperOK {
				continue
			}
			argsNode := callNode.ChildByFieldName("arguments")
			if kind(argsNode) != "arguments" {
				continue
			}
			var schemaSrcs []wrapperArgSource
			var handlerSrcs []wrapperArgSource
			badCall := false
			for arg := range children(argsNode) {
				if kind(arg) == "spread_element" {
					badCall = true
					break
				}
				src, ok := resolveParam(unwrapExpr(arg))
				if !ok {
					continue
				}
				switch {
				case src.kind == wrapSrcParamField &&
					(src.field == "inputSchema" || src.field == "schema" || src.field == "parameters"):
					if !slices.Contains(schemaSrcs, src) {
						schemaSrcs = append(schemaSrcs, src)
					}
				case src.kind == wrapSrcParam:
					if !slices.Contains(handlerSrcs, src) {
						handlerSrcs = append(handlerSrcs, src)
					}
				}
			}
			if badCall || len(schemaSrcs) != 1 || len(handlerSrcs) != 1 {
				continue
			}
			for field := range children(nameNode) {
				if field.Kind() == "rest_pattern" {
					continue
				}
				key := f.pairPatternKey(field)
				local := field
				if field.Kind() == "pair_pattern" {
					local = field.ChildByFieldName("value")
				}
				if local == nil {
					continue
				}
				localName := ""
				switch kind(local) {
				case "identifier", "shorthand_property_identifier_pattern":
					localName = f.text(local)
				case "assignment_pattern", "object_assignment_pattern":
					if left := local.ChildByFieldName("left"); kind(left) == "identifier" {
						localName = f.text(left)
					}
				}
				if localName == "" || badNames[localName] || paramNames[localName] {
					continue
				}
				switch key {
				case "inputSchema", "schema", "parameters":
					aliases[localName] = schemaSrcs[0]
				case "callback", "handler":
					aliases[localName] = handlerSrcs[0]
				}
			}
			f.remaining -= 16
			if f.remaining < 0 {
				return
			}
		}
	}
}

func (f *sourceFile) spreadConfigBaseSource(cfgNode *sitter.Node, resolveParam func(*sitter.Node) (wrapperArgSource, bool)) (wrapperArgSource, bool) {
	cfgNode = unwrapExpr(cfgNode)
	if cfgNode == nil || kind(cfgNode) != "object" || f.mutated[cfgNode.Id()] {
		return wrapperArgSource{}, false
	}
	var baseSrc wrapperArgSource
	sawSpread := false
	sawExplicit := false
	type explicitField struct {
		key string
		val *sitter.Node
	}
	var explicit []explicitField
	for item := range children(cfgNode) {
		if item.Kind() == "spread_element" {
			if sawSpread || sawExplicit {
				return wrapperArgSource{}, false
			}
			sawSpread = true
			base := unwrapExpr(first(item))
			src, ok := resolveParam(base)
			if !ok || src.kind != wrapSrcParam {
				return wrapperArgSource{}, false
			}
			baseSrc = src
			continue
		}
		var key string
		var val *sitter.Node
		switch item.Kind() {
		case "pair":
			key = f.propertyKeyText(item.ChildByFieldName("key"))
			val = item.ChildByFieldName("value")
		case "shorthand_property_identifier":
			key = f.text(item)
			val = item
		default:
			return wrapperArgSource{}, false
		}
		if key == "" || val == nil {
			return wrapperArgSource{}, false
		}
		sawExplicit = true
		explicit = append(explicit, explicitField{key: key, val: val})
	}
	if !sawSpread {
		return wrapperArgSource{}, false
	}
	isBaseSchemaField := func(src wrapperArgSource) bool {
		return src.kind == wrapSrcParamField && src.paramIdx == baseSrc.paramIdx &&
			(src.field == "inputSchema" || src.field == "schema" || src.field == "parameters")
	}
	for _, field := range explicit {
		val := unwrapExpr(field.val)
		switch field.key {
		case "inputSchema", "schema", "parameters":
			ok := false
			if src, found := resolveParam(val); found && isBaseSchemaField(src) {
				ok = true
			}
			if !ok {
				if inner := f.unwrapZodObjectWrapperArg(val); inner != nil {
					if src, found := resolveParam(inner); found && isBaseSchemaField(src) {
						ok = true
					}
				}
			}
			if !ok {
				return wrapperArgSource{}, false
			}
		case "description", "title", "annotations":
			src, ok := resolveParam(val)
			if !ok || src.kind != wrapSrcParamField || src.paramIdx != baseSrc.paramIdx || src.field != field.key {
				return wrapperArgSource{}, false
			}
		case "outputSchema":
			// Optional output schema may be forwarded or omitted without
			// affecting wrapper recognition.
		case "_meta", "icons", "execution":
		default:
			return wrapperArgSource{}, false
		}
	}
	return baseSrc, true
}
