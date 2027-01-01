package python

import (
	"context"
	"maps"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

type metaExprKind uint8

const (
	metaUnknown metaExprKind = iota
	metaString
	metaBool
	metaNone
	metaParam
	metaParamAttr
	metaHelperCall
	metaAnnotationsCtor
	metaConst
)

type summaryRef struct {
	local bool
	file  string
	fnID  uint64
	sym   symbol
}

type metaArg struct {
	keyword    string
	value      metaExpr
	splatKind  uint8 // 1 = **kwargs, 2 = *args
	splatParam string
	hasServer  bool
	origin     serverOrigin
}

type metaExpr struct {
	kind      metaExprKind
	str       string
	b         bool
	param     string
	attr      string
	ref       summaryRef
	args      []metaArg
	constExpr *constExpr
	file      string
}

type factoryParamSpec struct {
	name        string
	kwOnly      bool
	isArgs      bool
	isKwargs    bool
	hasDefault  bool
	defaultExpr metaExpr
}

type factoryToolArg struct {
	keyword       string
	value         metaExpr
	splatKw       bool
	splatParam    string
	splatUnknown  bool
	splatList     bool
	positionalOrd int
}

type decoratorFactorySummary struct {
	params        []factoryParamSpec
	toolArgs      []factoryToolArg
	receiver      serverOrigin
	receiverParam string
}

type annotationHelperSummary struct {
	params   []factoryParamSpec
	toolArgs []factoryToolArg
}

type pendingFactoryTool struct {
	site          model.Location
	factory       summaryRef
	args          []metaArg
	kwargsOpaque  bool
	listOpaque    bool
	handlerID     uint64
	stripReceiver string
	handler       *functionSummary
	loop          bool
}

type factoryGapCandidate struct {
	ownerFile string
	ownerID   uint64
	gap       model.UnresolvedRegistration
}

type resolvedMetaKind uint8

const (
	resolvedUnknown resolvedMetaKind = iota
	resolvedString
	resolvedBool
	resolvedNone
	resolvedKindAnnotation
)

type resolvedAnnotation struct {
	title             *string
	titleOpaque       bool
	readOnly          *bool
	readOnlyOpaque    bool
	destructive       *bool
	destructiveOpaque bool
	openWorld         *bool
	openWorldOpaque   bool
	opaque            bool
}

type resolvedMeta struct {
	kind resolvedMetaKind
	str  string
	b    bool
	ann  *resolvedAnnotation
}

type resolvedEnv struct {
	values   map[string]resolvedMeta
	kwValues map[string]map[string]resolvedMeta
	kwOpaque map[string]bool
}

func (f *sourceFile) fallbackWalk(root *sitter.Node, visit func(*sitter.Node)) {
	if root == nil {
		return
	}
	stack := []*sitter.Node{root}
	steps := 0
	for len(stack) > 0 {
		if steps >= 20000 {
			return
		}
		steps++
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		visit(n)
		var childNodes []*sitter.Node
		for child := range children(n) {
			childNodes = append(childNodes, child)
		}
		for i := len(childNodes) - 1; i >= 0; i-- {
			stack = append(stack, childNodes[i])
		}
	}
}

func fallbackRoot(n *sitter.Node) *sitter.Node {
	for n != nil && n.Parent() != nil {
		n = n.Parent()
	}
	return n
}

func isKnownBareToolImport(q string) bool {
	if q == `` || q == serverInstance {
		return false
	}
	switch q {
	case `fastmcp.tools.tool`, `fastmcp.tool`, `dedalus_mcp.tool`, `zeromcp.tool`, `mcp.tool`:
		return true
	}
	if strings.HasPrefix(q, `fastmcp.`) && strings.HasSuffix(q, `.tool`) {
		return true
	}
	if strings.HasPrefix(q, `mcp.`) && strings.HasSuffix(q, `.tool`) {
		return true
	}
	if strings.HasPrefix(q, `dedalus_mcp.`) && strings.HasSuffix(q, `.tool`) {
		return true
	}
	if strings.HasPrefix(q, `zeromcp.`) && strings.HasSuffix(q, `.tool`) {
		return true
	}
	return false
}

func (f *sourceFile) isTrustedImportedServer(obj *sitter.Node, env *scope) bool {
	if obj == nil || env == nil || obj.Kind() != `identifier` || f.sdkLine == 0 {
		return false
	}
	b := env.lookup(f.text(obj))
	if b.qualified == `` || b.qualified == serverInstance || b.imported.file != `` || b.imported.name == `` {
		return false
	}
	return trustedImportedMCPSymbol(b.imported.name, b.qualified)
}

func trustedImportedMCPSymbol(name, qualified string) bool {
	sym := strings.ToLower(name)
	switch sym {
	case "mcp", "mcp_server", "mcp_app", "server_mcp", "app_mcp":
		return true
	}
	module, ok := strings.CutSuffix(qualified, "."+name)
	if !ok {
		return false
	}
	for _, segment := range strings.FieldsFunc(strings.ToLower(module), func(r rune) bool { return r == '.' || r == '/' }) {
		switch segment {
		case "mcp", "fastmcp", "dedalus_mcp", "zeromcp":
			switch sym {
			case "server", "app", "instance":
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) receiverIsKnownServer(obj *sitter.Node, env *scope) bool {
	if obj == nil || env == nil {
		return false
	}
	sv := f.serverValue(obj, env)
	if sv.qualified == serverInstance || sv.low != nil {
		return true
	}
	if sv.origin.kind == originImport || sv.origin.kind == originConcrete {
		return true
	}
	if obj.Kind() == `identifier` {
		b := env.lookup(f.text(obj))
		if b.serverKind() != unknownServer || b.subclass != unknownServer {
			return true
		}
		if b.toolDecorator {
			return true
		}
	}
	return f.isTrustedImportedServer(obj, env)
}

func (f *sourceFile) isToolDecoratorExpr(n *sitter.Node, env *scope) bool {
	for n != nil && n.Kind() == `parenthesized_expression` {
		n = firstChild(n)
	}
	if n == nil || env == nil {
		return false
	}
	switch n.Kind() {
	case `attribute`:
		attr := f.text(n.ChildByFieldName(`attribute`))
		if attr != `tool` && attr != `mcp_tool` {
			return false
		}
		obj := n.ChildByFieldName(`object`)
		return obj != nil && f.receiverIsKnownServer(obj, env)
	case `identifier`:
		b := env.lookup(f.text(n))
		return b.toolDecorator || isKnownBareToolImport(b.qualified)
	case `call`:
		fn := n.ChildByFieldName(`function`)
		if fn == nil {
			return false
		}
		isCast := false
		if fn.Kind() == `identifier` && f.text(fn) == `cast` {
			b := env.lookup(f.text(fn))
			if b.fn == nil && (b.qualified == `` || b.qualified == `typing.cast`) {
				isCast = true
			}
		}
		if fn.Kind() == `attribute` && f.text(fn.ChildByFieldName(`attribute`)) == `cast` && env.resolve(f.text(fn)) == `typing.cast` {
			isCast = true
		}
		if !isCast {
			return false
		}
		args := n.ChildByFieldName(`arguments`)
		var pos []*sitter.Node
		for a := range children(args) {
			if a.Kind() != `keyword_argument` {
				pos = append(pos, a)
			}
		}
		if len(pos) >= 2 {
			return f.isToolDecoratorExpr(pos[1], env)
		}
		return false
	}
	return false
}

func (f *sourceFile) isServerToolWrapper(fnNode *sitter.Node, env *scope) bool {
	if fnNode == nil || env == nil {
		return false
	}
	found := false
	f.fallbackWalk(fnNode, func(n *sitter.Node) {
		if found || n.Kind() != `return_statement` {
			return
		}
		for c := range children(n) {
			for c != nil && c.Kind() == `parenthesized_expression` {
				c = firstChild(c)
			}
			if c == nil {
				continue
			}
			if c.Kind() == `call` {
				callee := c.ChildByFieldName(`function`)
				if callee != nil && callee.Kind() == `attribute` {
					attr := f.text(callee.ChildByFieldName(`attribute`))
					if attr == `tool` || attr == `mcp_tool` {
						obj := callee.ChildByFieldName(`object`)
						if obj != nil && f.receiverIsKnownServer(obj, env) {
							found = true
							return
						}
					}
				}
				if callee != nil && callee.Kind() == `identifier` && env.lookup(f.text(callee)).toolDecorator {
					found = true
					return
				}
			}
			if c.Kind() == `attribute` {
				attr := f.text(c.ChildByFieldName(`attribute`))
				if attr == `tool` || attr == `mcp_tool` {
					obj := c.ChildByFieldName(`object`)
					if obj != nil && f.receiverIsKnownServer(obj, env) {
						found = true
						return
					}
				}
			}
		}
	})
	return found
}

func (f *sourceFile) isCustomToolDecorator(fnNode *sitter.Node, site *sitter.Node, env *scope) bool {
	if fnNode == nil || site == nil || env == nil {
		return false
	}
	hasSetattr := false
	setattrKey := ""
	f.fallbackWalk(fnNode, func(n *sitter.Node) {
		if hasSetattr || n.Kind() != `call` {
			return
		}
		callee := n.ChildByFieldName(`function`)
		if callee == nil || callee.Kind() != `identifier` || f.text(callee) != `setattr` {
			return
		}
		args := n.ChildByFieldName(`arguments`)
		target := firstChild(args)
		if target == nil || target.Kind() != `identifier` || !f.identifierIsEnclosingParam(fnNode, n, f.text(target)) {
			return
		}
		hasSetattr = true
		if key := nthChild(args, 1); key != nil {
			if lit := f.metadataLiteral(key, env); lit != nil {
				setattrKey = *lit
			} else {
				setattrKey = f.text(key)
			}
		}
	})
	if !hasSetattr {
		return false
	}
	if f.fnContainsToolRegistration(fnNode, env) {
		return true
	}
	root := fallbackRoot(site)
	if root == nil {
		return false
	}
	targetName := f.decoratedFunctionName(site)
	linkedTarget := false
	hasRegistration := false
	keyLinked := false
	f.fallbackWalk(root, func(n *sitter.Node) {
		if n.Kind() != `call` {
			return
		}
		fn := n.ChildByFieldName(`function`)
		if fn == nil {
			return
		}
		if fn.Kind() == `call` {
			inner := fn.ChildByFieldName(`function`)
			if inner != nil && inner.Kind() == `attribute` {
				attr := f.text(inner.ChildByFieldName(`attribute`))
				if attr == `tool` || attr == `mcp_tool` {
					hasRegistration = true
					if targetName != "" && f.callHasIdentifierArg(n, targetName) {
						linkedTarget = true
					}
				}
			}
		}
		if fn.Kind() == `attribute` {
			attr := f.text(fn.ChildByFieldName(`attribute`))
			if attr == `tool` || attr == `mcp_tool` || attr == `add_tool` {
				hasRegistration = true
				if targetName != "" && f.callHasIdentifierArg(n, targetName) {
					linkedTarget = true
				}
			}
		}
		if setattrKey != "" && fn.Kind() == `identifier` && f.text(fn) == `getattr` {
			if key := nthChild(n.ChildByFieldName(`arguments`), 1); key != nil {
				value := f.text(key)
				if lit := f.metadataLiteral(key, env); lit != nil {
					value = *lit
				}
				if value == setattrKey {
					keyLinked = true
				}
			}
		}
	})
	return linkedTarget || (hasRegistration && keyLinked)
}

func (f *sourceFile) identifierIsEnclosingParam(stop, node *sitter.Node, name string) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == `function_definition` || p.Kind() == `lambda` {
			for param := range children(p.ChildByFieldName(`parameters`)) {
				if ident := parameterName(param); ident != nil && f.text(ident) == name {
					return true
				}
			}
		}
		if p.Id() == stop.Id() {
			break
		}
	}
	return false
}

func (f *sourceFile) decoratedFunctionName(site *sitter.Node) string {
	if site == nil || site.Parent() == nil || site.Parent().Kind() != `decorated_definition` {
		return ""
	}
	def := site.Parent().ChildByFieldName(`definition`)
	if def == nil || def.Kind() != `function_definition` {
		return ""
	}
	name := def.ChildByFieldName(`name`)
	if name == nil {
		return ""
	}
	return f.text(name)
}

func (f *sourceFile) callHasIdentifierArg(call *sitter.Node, name string) bool {
	for arg := range children(call.ChildByFieldName(`arguments`)) {
		if arg.Kind() == `identifier` && f.text(arg) == name {
			return true
		}
	}
	return false
}

func (f *sourceFile) fnContainsToolRegistration(fnNode *sitter.Node, env *scope) bool {
	found := false
	f.fallbackWalk(fnNode, func(n *sitter.Node) {
		if found || n.Kind() != `call` {
			return
		}
		fn := n.ChildByFieldName(`function`)
		if fn != nil && fn.Kind() == `call` {
			fn = fn.ChildByFieldName(`function`)
		}
		if fn == nil {
			return
		}
		switch fn.Kind() {
		case `attribute`:
			attr := f.text(fn.ChildByFieldName(`attribute`))
			if attr != `tool` && attr != `mcp_tool` && attr != `add_tool` {
				return
			}
			obj := fn.ChildByFieldName(`object`)
			if obj != nil && f.receiverIsKnownServer(obj, env) {
				found = true
			}
		case `identifier`:
			b := env.lookup(f.text(fn))
			if b.toolDecorator || isKnownBareToolImport(b.qualified) {
				found = true
			}
		}
	})
	return found
}

func (f *sourceFile) isBareToolDecorator(name string, env *scope, site *sitter.Node) bool {
	if name == `` || env == nil {
		return false
	}
	b := env.lookup(name)
	if b.toolDecorator {
		return true
	}
	if isKnownBareToolImport(b.qualified) {
		return true
	}
	if b.fn != nil && b.fn.node != nil {
		if f.isServerToolWrapper(b.fn.node, env) {
			return true
		}
		if f.isCustomToolDecorator(b.fn.node, site, env) {
			return true
		}
	}
	return false
}

func (f *sourceFile) isWrapperReturnCall(call *sitter.Node) bool {
	if call == nil || call.Parent() == nil || call.Parent().Kind() != `return_statement` {
		return false
	}
	var fnNode *sitter.Node
	for p := call.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == `function_definition` {
			fnNode = p
			break
		}
	}
	if fnNode == nil {
		return false
	}
	first := firstChild(call.ChildByFieldName(`arguments`))
	if first == nil || first.Kind() != `identifier` {
		return false
	}
	paramName := f.text(first)
	for param := range children(fnNode.ChildByFieldName(`parameters`)) {
		if ident := parameterName(param); ident != nil && f.text(ident) == paramName {
			return true
		}
	}
	return false
}

func (f *sourceFile) matchClassToolRegister(call *sitter.Node, env *scope, state walkState) bool {
	if call == nil || env == nil {
		return false
	}
	callee := call.ChildByFieldName(`function`)
	if callee == nil {
		return false
	}
	calleeName := ``
	switch callee.Kind() {
	case `identifier`:
		calleeName = f.text(callee)
	case `attribute`:
		if f.text(callee.ChildByFieldName(`attribute`)) != `add_tool` {
			return false
		}
	default:
		return false
	}
	args := call.ChildByFieldName(`arguments`)
	if args == nil {
		return false
	}
	loopVar := ``
	selfName := ``
	foundGetattr := false
	for a := range children(args) {
		if a.Kind() == `keyword_argument` || a.Kind() != `call` {
			continue
		}
		fn := a.ChildByFieldName(`function`)
		if fn == nil || fn.Kind() != `identifier` || f.text(fn) != `getattr` {
			continue
		}
		var pos []*sitter.Node
		for ga := range children(a.ChildByFieldName(`arguments`)) {
			if ga.Kind() != `keyword_argument` {
				pos = append(pos, ga)
			}
		}
		if len(pos) < 2 || pos[0].Kind() != `identifier` || pos[1].Kind() != `identifier` {
			continue
		}
		selfName = f.text(pos[0])
		loopVar = f.text(pos[1])
		foundGetattr = true
		break
	}
	if !foundGetattr {
		return false
	}
	var forNode *sitter.Node
	for p := call.Parent(); p != nil; p = p.Parent() {
		if p.Kind() != `for_statement` {
			continue
		}
		right := p.ChildByFieldName(`right`)
		if right == nil || right.Kind() != `call` {
			continue
		}
		fn := right.ChildByFieldName(`function`)
		if fn == nil || fn.Kind() != `identifier` || f.text(fn) != `dir` {
			continue
		}
		first := firstChild(right.ChildByFieldName(`arguments`))
		if first == nil || first.Kind() != `identifier` || f.text(first) != selfName {
			continue
		}
		left := p.ChildByFieldName(`left`)
		if left != nil && left.Kind() == `identifier` && f.text(left) == loopVar {
			forNode = p
			break
		}
	}
	if forNode == nil {
		return false
	}
	var classNode *sitter.Node
	for p := call.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == `class_definition` {
			classNode = p
			break
		}
	}
	if classNode == nil {
		return false
	}
	if callee.Kind() == `identifier` {
		var fnNode *sitter.Node
		for p := call.Parent(); p != nil; p = p.Parent() {
			if p.Kind() == `function_definition` {
				fnNode = p
				break
			}
		}
		if fnNode == nil {
			return false
		}
		aliasOK := false
		f.fallbackWalk(fnNode, func(n *sitter.Node) {
			if aliasOK || n.Kind() != `assignment` {
				return
			}
			left := n.ChildByFieldName(`left`)
			right := n.ChildByFieldName(`right`)
			if left != nil && right != nil && left.Kind() == `identifier` && f.text(left) == calleeName && right.Kind() == `attribute` && f.text(right.ChildByFieldName(`attribute`)) == `add_tool` {
				aliasOK = true
			}
		})
		if !aliasOK {
			return false
		}
	}
	if f.sdkLine == 0 && !f.classReferencesMCPServer(classNode, env) {
		return false
	}
	prefix := `tool_`
	f.fallbackWalk(forNode, func(n *sitter.Node) {
		if n.Kind() != `call` {
			return
		}
		fn := n.ChildByFieldName(`function`)
		if fn != nil && fn.Kind() == `attribute` && f.text(fn.ChildByFieldName(`attribute`)) == `startswith` {
			a := firstChild(n.ChildByFieldName(`arguments`))
			if a != nil {
				if lit := f.literal(a); lit != nil && *lit != `` {
					prefix = *lit
				}
			}
		}
	})
	var methods []*sitter.Node
	for stmt := range children(classNode.ChildByFieldName(`body`)) {
		var fn *sitter.Node
		if stmt.Kind() == `function_definition` {
			fn = stmt
		} else if stmt.Kind() == `decorated_definition` {
			fn = stmt.ChildByFieldName(`definition`)
		}
		if fn == nil || fn.Kind() != `function_definition` {
			continue
		}
		if strings.HasPrefix(f.text(fn.ChildByFieldName(`name`)), prefix) {
			methods = append(methods, fn)
		}
	}
	if len(methods) == 0 {
		return false
	}
	for _, mNode := range methods {
		if !f.allowRegistration() {
			return false
		}
		mName := f.text(mNode.ChildByFieldName(`name`))
		toolName := strings.TrimPrefix(mName, prefix)
		if toolName == `` {
			toolName = mName
		}
		loc := f.location(mNode)
		if loc == nil {
			continue
		}
		siteCopy := *loc
		reg := registration{}
		reg.DeclarationLocation = &siteCopy
		reg.SourceLocation = &siteCopy
		if doc := docstring(mNode); doc != nil {
			reg.DeclaredDescription, reg.DescriptionResolved = f.toolDescription(&reg, doc, env)
		} else {
			reg.DescriptionResolved = false
		}
		if fnDef := f.function(mNode, env); fnDef != nil {
			params := fnDef.params
			if len(params) > 0 && params[0].Name == selfName {
				params = params[1:]
			}
			reg.Parameters = slices.Clone(params)
			reg.parameterGaps()
		}
		reg.Name = toolName
		n := toolName
		reg.name = &n
		idx := len(f.tools)
		f.tools = append(f.tools, reg)
		f.materializedTools = true
		if bodyNode := mNode.ChildByFieldName(`body`); bodyNode != nil {
			f.handlers = append(f.handlers, handlerUse{idx, bodyNode.Id()})
		}
	}
	return true
}

func (f *sourceFile) classReferencesMCPServer(classNode *sitter.Node, env *scope) bool {
	if classNode == nil {
		return false
	}
	if f.serverSubclass(classNode, env) != unknownServer {
		return true
	}
	found := false
	f.fallbackWalk(classNode, func(n *sitter.Node) {
		if found || n == nil {
			return
		}
		switch n.Kind() {
		case `identifier`, `attribute`:
			if f.serverType(n, env) != unknownServer {
				found = true
			}
		}
	})
	return found
}

type rawFactoryParam struct {
	name     string
	node     *sitter.Node
	kwOnly   bool
	isArgs   bool
	isKwargs bool
}

func (f *sourceFile) rawFunctionParams(fn *sitter.Node) []rawFactoryParam {
	var out []rawFactoryParam
	if fn == nil {
		return out
	}
	kwOnly := false
	for param := range children(fn.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator":
			continue
		case "keyword_separator":
			kwOnly = true
			continue
		}
		nameNode := parameterName(param)
		if nameNode == nil {
			continue
		}
		entry := rawFactoryParam{name: f.text(nameNode), node: param, kwOnly: kwOnly}
		paramKind := param.Kind()
		if paramKind == "typed_parameter" {
			if inner := firstChild(param); inner != nil {
				paramKind = inner.Kind()
			}
		}
		if paramKind == "list_splat_pattern" {
			entry.isArgs, entry.kwOnly = true, true
		}
		if paramKind == "dictionary_splat_pattern" {
			entry.isKwargs, entry.kwOnly = true, true
		}
		out = append(out, entry)
	}
	return out
}

func (f *sourceFile) factoryParamSpecs(fn *sitter.Node, env *scope) ([]factoryParamSpec, map[string]bool) {
	raw := f.rawFunctionParams(fn)
	names := make(map[string]bool, len(raw))
	for _, p := range raw {
		names[p.name] = true
	}
	params := make([]factoryParamSpec, 0, len(raw))
	for _, p := range raw {
		spec := factoryParamSpec{name: p.name, kwOnly: p.kwOnly, isArgs: p.isArgs, isKwargs: p.isKwargs}
		if value := p.node.ChildByFieldName("value"); value != nil {
			spec.hasDefault = true
			spec.defaultExpr = f.parseFactoryTemplateExpr(value, names, env, 0)
		}
		params = append(params, spec)
	}
	return params, names
}

func (f *sourceFile) isAnnotationsCallee(callee *sitter.Node, env *scope) bool {
	if callee == nil {
		return false
	}
	if isToolAnnotationsClass(env.resolve(f.text(callee))) {
		return true
	}
	if callee.Kind() == "identifier" && f.text(callee) == "ToolAnnotations" {
		if f.isVarMutated("ToolAnnotations", env) {
			return false
		}
		b := env.lookup("ToolAnnotations")
		return !b.parameter && b.imported.file == "" && b.fn == nil && b.class == nil
	}
	return false
}

func (f *sourceFile) templateSummaryRef(callee *sitter.Node, env *scope) (summaryRef, bool) {
	if callee == nil {
		return summaryRef{}, false
	}
	switch callee.Kind() {
	case "identifier":
		name := f.text(callee)
		b := env.lookup(name)
		if b.fn != nil {
			return summaryRef{local: true, file: f.path, fnID: b.fn.id}, true
		}
		if b.imported.file != "" {
			return summaryRef{sym: b.imported}, true
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(callee.ChildByFieldName("object"), f.text(callee.ChildByFieldName("attribute")), env); sym.file != "" {
			return summaryRef{sym: sym}, true
		}
	}
	return summaryRef{}, false
}

func (f *sourceFile) parseFactoryTemplateExpr(n *sitter.Node, paramNames map[string]bool, env *scope, depth int) metaExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return metaExpr{kind: metaUnknown}
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return metaExpr{kind: metaUnknown}
	}
	if s := f.literal(n); s != nil {
		return metaExpr{kind: metaString, str: *s}
	}
	switch n.Kind() {
	case "true":
		return metaExpr{kind: metaBool, b: true}
	case "false":
		return metaExpr{kind: metaBool, b: false}
	case "none":
		return metaExpr{kind: metaNone}
	case "identifier":
		name := f.text(n)
		if paramNames[name] {
			return metaExpr{kind: metaParam, param: name}
		}
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		if ce := f.buildConstExpr(n, env); ce != nil {
			return metaExpr{kind: metaConst, constExpr: ce, file: f.path}
		}
		return metaExpr{kind: metaUnknown}
	case "attribute":
		obj := n.ChildByFieldName("object")
		attr := f.text(n.ChildByFieldName("attribute"))
		if obj != nil && obj.Kind() == "identifier" && paramNames[f.text(obj)] {
			return metaExpr{kind: metaParamAttr, param: f.text(obj), attr: attr}
		}
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		if ce := f.buildConstExpr(n, env); ce != nil {
			return metaExpr{kind: metaConst, constExpr: ce, file: f.path}
		}
		return metaExpr{kind: metaUnknown}
	case "call":
		callee := n.ChildByFieldName("function")
		if callee == nil {
			return metaExpr{kind: metaUnknown}
		}
		callArgs := f.parseTemplateArgs(n.ChildByFieldName("arguments"), paramNames, env, depth+1)
		if f.isAnnotationsCallee(callee, env) {
			return metaExpr{kind: metaAnnotationsCtor, args: callArgs}
		}
		if ref, ok := f.templateSummaryRef(callee, env); ok {
			return metaExpr{kind: metaHelperCall, ref: ref, args: callArgs}
		}
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		return metaExpr{kind: metaUnknown}
	case "subscript":
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
	}
	return metaExpr{kind: metaUnknown}
}

func (f *sourceFile) parseTemplateArgs(args *sitter.Node, paramNames map[string]bool, env *scope, depth int) []metaArg {
	var out []metaArg
	for arg := range children(args) {
		switch arg.Kind() {
		case "keyword_argument":
			out = append(out, metaArg{
				keyword: f.text(arg.ChildByFieldName("name")),
				value:   f.parseFactoryTemplateExpr(arg.ChildByFieldName("value"), paramNames, env, depth),
			})
		case "dictionary_splat":
			inner := f.parseFactoryTemplateExpr(firstChild(arg), paramNames, env, depth)
			ma := metaArg{value: inner, splatKind: 1}
			if inner.kind == metaParam {
				ma.splatParam = inner.param
			} else {
				ma.splatParam = ""
			}
			out = append(out, ma)
		case "list_splat":
			out = append(out, metaArg{value: f.parseFactoryTemplateExpr(firstChild(arg), paramNames, env, depth), splatKind: 2})
		default:
			out = append(out, metaArg{value: f.parseFactoryTemplateExpr(arg, paramNames, env, depth)})
		}
	}
	return out
}

func (f *sourceFile) parseTemplateToolArgs(args *sitter.Node, paramNames map[string]bool, env *scope, depth int) []factoryToolArg {
	var out []factoryToolArg
	pos := 0
	for arg := range children(args) {
		switch arg.Kind() {
		case "keyword_argument":
			out = append(out, factoryToolArg{
				keyword: f.text(arg.ChildByFieldName("name")),
				value:   f.parseFactoryTemplateExpr(arg.ChildByFieldName("value"), paramNames, env, depth),
			})
		case "dictionary_splat":
			inner := f.parseFactoryTemplateExpr(firstChild(arg), paramNames, env, depth)
			ta := factoryToolArg{splatKw: true, value: inner}
			if inner.kind == metaParam {
				ta.splatParam = inner.param
			} else {
				ta.splatUnknown = true
			}
			out = append(out, ta)
		case "list_splat":
			out = append(out, factoryToolArg{splatList: true, value: f.parseFactoryTemplateExpr(firstChild(arg), paramNames, env, depth)})
		default:
			out = append(out, factoryToolArg{
				positionalOrd: pos,
				value:         f.parseFactoryTemplateExpr(arg, paramNames, env, depth),
			})
			pos++
		}
	}
	return out
}

func (f *sourceFile) summarizeDecoratorDefinitions(fn *sitter.Node, outer *scope) {
	if fn == nil || fn.Kind() != "function_definition" || f.remaining < 0 {
		return
	}
	id := f.fnID(fn)
	if helper := f.summarizeKwargsHelper(fn, outer); helper != nil {
		if f.kwargsHelpers == nil {
			f.kwargsHelpers = make(map[uint64]*kwargsHelperSummary)
		}
		if f.allowExpansion(64 + len(f.path)) {
			f.kwargsHelpers[id] = helper
		}
	}
	if loopHelper := f.summarizeDictKeyLoopHelper(fn, outer); loopHelper != nil {
		if f.dictKeyHelpers == nil {
			f.dictKeyHelpers = make(map[uint64]*dictKeyLoopSummary)
		}
		if f.dictKeyHelperFns == nil {
			f.dictKeyHelperFns = make(map[uintptr]bool)
		}
		if f.decoratorFactoryFns == nil {
			f.decoratorFactoryFns = make(map[uintptr]bool)
		}
		if f.allowExpansion(64 + len(f.path)) {
			f.dictKeyHelpers[id] = loopHelper
			f.dictKeyHelperFns[fn.Id()] = true
		}
	}
	if helper := f.summarizeAnnotationHelper(fn, outer); helper != nil {
		if f.annotationHelpers == nil {
			f.annotationHelpers = make(map[uint64]*annotationHelperSummary)
		}
		if f.decoratorFactoryFns == nil {
			f.decoratorFactoryFns = make(map[uintptr]bool)
		}
		if f.allowExpansion(64 + len(f.path)) {
			f.annotationHelpers[id] = helper
			f.decoratorFactoryFns[fn.Id()] = true
		}
	}
	if factory := f.summarizeDecoratorFactory(fn, outer); factory != nil {
		if f.decoratorFactories == nil {
			f.decoratorFactories = make(map[uint64]*decoratorFactorySummary)
		}
		if f.decoratorFactoryFns == nil {
			f.decoratorFactoryFns = make(map[uintptr]bool)
		}
		if f.allowExpansion(64 + len(f.path)) {
			f.decoratorFactories[id] = factory
			f.decoratorFactoryFns[fn.Id()] = true
		}
	}
}

func (f *sourceFile) enclosingFactoryRoot(node *sitter.Node) (*sitter.Node, bool) {
	var root *sitter.Node
	for p := node; p != nil; p = p.Parent() {
		if p.Kind() == "function_definition" && f.decoratorFactoryFns[p.Id()] {
			root = p
		}
	}
	return root, root != nil
}

func (f *sourceFile) recordFactoryGapCandidate(call, fnNode *sitter.Node) bool {
	if fnNode == nil {
		return true
	}
	loc := f.location(call)
	if loc == nil {
		return true
	}
	if !f.allowExpansion(64 + len(f.path)) {
		return false
	}
	f.factoryGapCandidates = append(f.factoryGapCandidates, factoryGapCandidate{
		ownerFile: f.path,
		ownerID:   f.fnID(fnNode),
		gap:       model.UnresolvedRegistration{Path: loc.Path, Line: loc.StartLine, Reason: "unresolved_handler"},
	})
	return true
}

func (f *sourceFile) summarizeDecoratorFactory(fn *sitter.Node, outer *scope) *decoratorFactorySummary {
	params, names := f.factoryParamSpecs(fn, outer)
	return f.analyzeFactoryFunction(fn, outer, names, params, 0)
}

func (f *sourceFile) analyzeFactoryFunction(fn *sitter.Node, env *scope, paramNames map[string]bool, params []factoryParamSpec, depth int) *decoratorFactorySummary {
	if fn == nil || depth > maxConstDepth {
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	vars := make(map[string]*sitter.Node)
	nested := make(map[string]*sitter.Node)
	var returns []*sitter.Node
	for stmt := range children(body) {
		switch stmt.Kind() {
		case "expression_statement":
			expr := firstChild(stmt)
			if expr != nil && expr.Kind() == "assignment" {
				left := expr.ChildByFieldName("left")
				right := expr.ChildByFieldName("right")
				if left != nil && left.Kind() == "identifier" && right != nil {
					vars[f.text(left)] = right
				}
			}
		case "function_definition":
			if name := stmt.ChildByFieldName("name"); name != nil {
				nested[f.text(name)] = stmt
			}
		case "decorated_definition":
			def := stmt.ChildByFieldName("definition")
			if def != nil && def.Kind() == "function_definition" {
				if name := def.ChildByFieldName("name"); name != nil {
					nested[f.text(name)] = def
				}
			}
		case "return_statement":
			returns = append(returns, firstChild(stmt))
		case "if_statement", "for_statement", "while_statement", "try_statement", "with_statement", "match_statement":
			if nodeContainsReturn(stmt) {
				return nil
			}
		}
	}
	if len(returns) != 1 {
		return nil
	}
	seenNested := make(map[string]bool)
	var resolve func(target *sitter.Node, level int) *decoratorFactorySummary
	resolve = func(target *sitter.Node, level int) *decoratorFactorySummary {
		if target == nil || level > maxConstDepth {
			return nil
		}
		for d := 0; target != nil && target.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
			target = firstChild(target)
		}
		if target == nil {
			return nil
		}
		switch target.Kind() {
		case "identifier":
			name := f.text(target)
			if assigned := vars[name]; assigned != nil {
				return resolve(assigned, level+1)
			}
			if sub := nested[name]; sub != nil && !seenNested[name] {
				seenNested[name] = true
				return f.analyzeFactoryFunction(sub, env, paramNames, params, depth+1)
			}
			return nil
		case "call":
			fnNode := target.ChildByFieldName("function")
			if fnNode != nil && fnNode.Kind() == "call" {
				if summary := f.summarizeFactoryToolCall(fnNode, env, paramNames, params); summary != nil {
					return summary
				}
			}
			if summary := f.summarizeFactoryToolCall(target, env, paramNames, params); summary != nil {
				return summary
			}
		}
		return nil
	}
	return resolve(returns[0], 0)
}

func nodeContainsReturn(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	found := false
	var walk func(*sitter.Node, int)
	walk = func(cur *sitter.Node, depth int) {
		if found || cur == nil || depth > maxDepth {
			return
		}
		if cur.Kind() == "function_definition" || cur.Kind() == "lambda" {
			return
		}
		if cur.Kind() == "return_statement" {
			found = true
			return
		}
		for child := range children(cur) {
			walk(child, depth+1)
		}
	}
	walk(n, 0)
	return found
}

func (f *sourceFile) summarizeFactoryToolCall(call *sitter.Node, env *scope, paramNames map[string]bool, params []factoryParamSpec) *decoratorFactorySummary {
	if call == nil || call.Kind() != "call" {
		return nil
	}
	fnNode := call.ChildByFieldName("function")
	if fnNode == nil || fnNode.Kind() != "attribute" {
		return nil
	}
	method := f.text(fnNode.ChildByFieldName("attribute"))
	if method != "tool" && method != "mcp_tool" {
		return nil
	}
	receiver, receiverParam, ok := f.summarizeFactoryReceiver(fnNode.ChildByFieldName("object"), env, paramNames)
	if !ok {
		return nil
	}
	return &decoratorFactorySummary{
		params:        params,
		toolArgs:      f.parseTemplateToolArgs(call.ChildByFieldName("arguments"), paramNames, env, 0),
		receiver:      receiver,
		receiverParam: receiverParam,
	}
}

func (f *sourceFile) summarizeFactoryReceiver(obj *sitter.Node, env *scope, paramNames map[string]bool) (serverOrigin, string, bool) {
	for d := 0; obj != nil && obj.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		obj = firstChild(obj)
	}
	if obj == nil {
		return serverOrigin{}, "", false
	}
	if obj.Kind() == "identifier" && paramNames[f.text(obj)] {
		return serverOrigin{}, f.text(obj), true
	}
	sv := f.serverValue(obj, env)
	if sv.low != nil {
		return serverOrigin{}, "", false
	}
	if sv.qualified != serverInstance && sv.origin.kind == originNone {
		return serverOrigin{}, "", false
	}
	if sv.origin.kind == originNone {
		return serverOrigin{}, "", false
	}
	origin := sv.origin
	if origin.role == lowLevelServer {
		return serverOrigin{}, "", false
	}
	if origin.kind == originConcrete && origin.role == unknownServer {
		origin.role = fastServer
	}
	return origin, "", true
}

func (f *sourceFile) summarizeAnnotationHelper(fn *sitter.Node, env *scope) *annotationHelperSummary {
	params, names := f.factoryParamSpecs(fn, env)
	body := fn.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	vars := make(map[string]*sitter.Node)
	var returns []*sitter.Node
	for stmt := range children(body) {
		switch stmt.Kind() {
		case "expression_statement":
			expr := firstChild(stmt)
			if expr != nil && expr.Kind() == "assignment" {
				left := expr.ChildByFieldName("left")
				right := expr.ChildByFieldName("right")
				if left != nil && left.Kind() == "identifier" && right != nil {
					vars[f.text(left)] = right
				}
			}
		case "return_statement":
			returns = append(returns, firstChild(stmt))
		case "function_definition", "decorated_definition":
			// Nested definitions own their returns.
		default:
			if nodeContainsReturn(stmt) {
				return nil
			}
		}
	}
	if len(returns) != 1 {
		return nil
	}
	target := returns[0]
	for d := 0; target != nil && target.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		target = firstChild(target)
	}
	if target == nil {
		return nil
	}
	if target.Kind() == "identifier" {
		if assigned := vars[f.text(target)]; assigned != nil {
			target = assigned
		}
	}
	if target == nil || target.Kind() != "call" {
		return nil
	}
	if !f.isAnnotationsCallee(target.ChildByFieldName("function"), env) {
		return nil
	}
	return &annotationHelperSummary{
		params:   params,
		toolArgs: f.parseTemplateToolArgs(target.ChildByFieldName("arguments"), names, env, 0),
	}
}

func (f *sourceFile) parseCallsiteMetaExpr(n *sitter.Node, env *scope, depth int) metaExpr {
	if n == nil || depth > maxConstDepth || f.remaining < 0 {
		return metaExpr{kind: metaUnknown}
	}
	for d := 0; n != nil && n.Kind() == "parenthesized_expression" && d < maxDepth; d++ {
		n = firstChild(n)
	}
	if n == nil {
		return metaExpr{kind: metaUnknown}
	}
	if s := f.literal(n); s != nil {
		return metaExpr{kind: metaString, str: *s}
	}
	switch n.Kind() {
	case "true":
		return metaExpr{kind: metaBool, b: true}
	case "false":
		return metaExpr{kind: metaBool, b: false}
	case "none":
		return metaExpr{kind: metaNone}
	case "identifier":
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		if ce := f.buildConstExpr(n, env); ce != nil {
			return metaExpr{kind: metaConst, constExpr: ce, file: f.path}
		}
		return metaExpr{kind: metaUnknown}
	case "attribute", "subscript":
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		if ce := f.buildConstExpr(n, env); ce != nil {
			return metaExpr{kind: metaConst, constExpr: ce, file: f.path}
		}
		return metaExpr{kind: metaUnknown}
	case "call":
		callee := n.ChildByFieldName("function")
		if callee == nil {
			return metaExpr{kind: metaUnknown}
		}
		callArgs := f.collectMetaCallArgs(n.ChildByFieldName("arguments"), env, depth+1)
		if f.isAnnotationsCallee(callee, env) {
			return metaExpr{kind: metaAnnotationsCtor, args: callArgs}
		}
		if ref, ok := f.templateSummaryRef(callee, env); ok {
			return metaExpr{kind: metaHelperCall, ref: ref, args: callArgs}
		}
		if s := f.metadataLiteral(n, env); s != nil {
			return metaExpr{kind: metaString, str: *s}
		}
		return metaExpr{kind: metaUnknown}
	}
	return metaExpr{kind: metaUnknown}
}

func (f *sourceFile) collectMetaCallArgs(args *sitter.Node, env *scope, depth int) []metaArg {
	var out []metaArg
	for arg := range children(args) {
		switch arg.Kind() {
		case "keyword_argument":
			valNode := arg.ChildByFieldName("value")
			ma := metaArg{
				keyword: f.text(arg.ChildByFieldName("name")),
				value:   f.parseCallsiteMetaExpr(valNode, env, depth+1),
			}
			if sv := f.serverValue(valNode, env); sv.origin.kind != originNone {
				ma.hasServer, ma.origin = true, sv.origin
			}
			out = append(out, ma)
		case "dictionary_splat":
			out = append(out, metaArg{value: metaExpr{kind: metaUnknown}, splatKind: 1})
		case "list_splat":
			out = append(out, metaArg{value: metaExpr{kind: metaUnknown}, splatKind: 2})
		default:
			ma := metaArg{value: f.parseCallsiteMetaExpr(arg, env, depth+1)}
			if sv := f.serverValue(arg, env); sv.origin.kind != originNone {
				ma.hasServer, ma.origin = true, sv.origin
			}
			out = append(out, ma)
		}
	}
	return out
}

func (f *sourceFile) decoratorFactoryCallRef(callee *sitter.Node, env *scope) (summaryRef, bool) {
	if callee == nil {
		return summaryRef{}, false
	}
	switch callee.Kind() {
	case "identifier":
		name := f.text(callee)
		b := env.lookup(name)
		if b.fn != nil {
			if f.decoratorFactories != nil && f.decoratorFactories[b.fn.id] != nil {
				return summaryRef{local: true, file: f.path, fnID: b.fn.id}, true
			}
			return summaryRef{}, false
		}
		if b.imported.file != "" && !isKnownBareToolImport(b.qualified) {
			return summaryRef{sym: b.imported}, true
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(callee.ChildByFieldName("object"), f.text(callee.ChildByFieldName("attribute")), env); sym.file != "" {
			return summaryRef{sym: sym}, true
		}
	}
	return summaryRef{}, false
}

func (f *sourceFile) tryStageFactoryDecorator(dec, fn, callee, args *sitter.Node, env *scope, loop bool) (bool, bool) {
	ref, ok := f.decoratorFactoryCallRef(callee, env)
	if !ok {
		return false, true
	}
	callArgs := f.collectMetaCallArgs(args, env, 0)
	kwargsOpaque, listOpaque := false, false
	for _, a := range callArgs {
		switch a.splatKind {
		case 1:
			kwargsOpaque = true
		case 2:
			listOpaque = true
		}
	}
	if !f.allowExpansion(64 + len(f.path)) {
		return true, false
	}
	stripReceiver := ""
	if fn != nil && fn.Parent() != nil && fn.Parent().Kind() == "decorated_definition" && env != nil && env.classSummary != nil {
		kind := f.methodDecoratorKind(fn.Parent(), env)
		if kind != "staticmethod" && (kind != "" || f.methodClass(fn) != nil) {
			if first := firstChild(fn.ChildByFieldName("parameters")); first != nil {
				if ident := parameterName(first); ident != nil {
					stripReceiver = f.text(ident)
				}
			}
		}
	}
	f.pendingFactoryTools = append(f.pendingFactoryTools, pendingFactoryTool{
		site:          *f.location(dec),
		factory:       ref,
		args:          callArgs,
		kwargsOpaque:  kwargsOpaque,
		listOpaque:    listOpaque,
		handlerID:     f.fnID(fn),
		stripReceiver: stripReceiver,
		loop:          loop,
	})
	return true, true
}

func (f *sourceFile) finalizePendingFactoryTools() bool {
	for i := range f.pendingFactoryTools {
		p := &f.pendingFactoryTools[i]
		def := f.fnDefsByID[p.handlerID]
		if def == nil {
			continue
		}
		if fn := f.buildLocalFunctionSummary(def); fn != nil {
			if p.stripReceiver != "" && len(fn.params) > 0 && fn.params[0].Name == p.stripReceiver {
				fnCopy := *fn
				fnCopy.params = slices.Clone(fn.params[1:])
				p.handler = &fnCopy
			} else {
				p.handler = fn
			}
		}
	}
	return true
}

type evaluatedCallArg struct {
	keyword   string
	splatKind uint8
	value     resolvedMeta
	hasServer bool
	origin    serverOrigin
}

type paramBindings struct {
	values    map[string]resolvedMeta
	kwargs    map[string]map[string]resolvedMeta
	kwOpaque  map[string]bool
	servers   map[string]serverOrigin
	hasServer map[string]bool
	valid     bool
	opaqueKw  bool
	posOpaque bool
}

type factoryResolver struct {
	modules map[string]*moduleSummary
	budget  *int
}

func resolveDecoratorFactoryTarget(modules map[string]*moduleSummary, ref summaryRef, depth int, budget *int) (string, uint64, bool) {
	if depth > maxPropDepth {
		return "", 0, false
	}
	if ref.local {
		if modules[ref.file] == nil || ref.fnID == 0 {
			return "", 0, false
		}
		return ref.file, ref.fnID, true
	}
	cur := ref.sym
	seen := make(map[symbol]bool)
	for i := 0; i <= maxPropDepth; i++ {
		*budget -= 16
		if *budget < 0 || cur.file == "" || cur.name == "" || seen[cur] {
			return "", 0, false
		}
		seen[cur] = true
		m := modules[cur.file]
		if m == nil {
			return "", 0, false
		}
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			return "", 0, false
		}
		if e.ref.file != "" {
			cur = e.ref
			continue
		}
		if e.fn != nil && e.fn.id != 0 {
			return cur.file, e.fn.id, true
		}
		return "", 0, false
	}
	return "", 0, false
}

func resolveFactorySummary(modules map[string]*moduleSummary, ref summaryRef, depth int, budget *int) (*decoratorFactorySummary, string) {
	file, id, ok := resolveDecoratorFactoryTarget(modules, ref, depth, budget)
	if !ok {
		return nil, ""
	}
	m := modules[file]
	if m == nil {
		return nil, ""
	}
	return m.decoratorFactories[id], file
}

func resolveAnnotationHelperSummary(modules map[string]*moduleSummary, ref summaryRef, depth int, budget *int) (*annotationHelperSummary, string) {
	if depth > maxPropDepth {
		return nil, ""
	}
	if ref.local {
		m := modules[ref.file]
		if m == nil {
			return nil, ""
		}
		return m.annotationHelpers[ref.fnID], ref.file
	}
	cur := ref.sym
	seen := make(map[symbol]bool)
	for i := 0; i <= maxPropDepth; i++ {
		*budget -= 16
		if *budget < 0 || cur.file == "" || cur.name == "" || seen[cur] {
			return nil, ""
		}
		seen[cur] = true
		m := modules[cur.file]
		if m == nil {
			return nil, ""
		}
		e, ok := m.exports[cur.name]
		if !ok || e.unstable {
			return nil, ""
		}
		if e.ref.file != "" {
			cur = e.ref
			continue
		}
		if e.fn != nil {
			return m.annotationHelpers[e.fn.id], cur.file
		}
		return nil, ""
	}
	return nil, ""
}

func (r *factoryResolver) evalCallArgs(args []metaArg, env resolvedEnv, depth int, seen map[summaryRef]bool) []evaluatedCallArg {
	out := make([]evaluatedCallArg, 0, len(args))
	for _, arg := range args {
		eval := evaluatedCallArg{
			keyword:   arg.keyword,
			splatKind: arg.splatKind,
			hasServer: arg.hasServer,
			origin:    arg.origin,
		}
		if arg.splatKind != 0 {
			eval.value = resolvedMeta{kind: resolvedUnknown}
		} else {
			eval.value = r.evalExpr(arg.value, env, depth+1, seen)
		}
		out = append(out, eval)
	}
	return out
}

func (r *factoryResolver) bindParams(params []factoryParamSpec, args []evaluatedCallArg, depth int, seen map[summaryRef]bool) paramBindings {
	b := paramBindings{
		values:    make(map[string]resolvedMeta),
		kwargs:    make(map[string]map[string]resolvedMeta),
		kwOpaque:  make(map[string]bool),
		servers:   make(map[string]serverOrigin),
		hasServer: make(map[string]bool),
		valid:     true,
	}
	var positional []evaluatedCallArg
	keywords := make(map[string]evaluatedCallArg)
	sawPosSplat := false
	for _, arg := range args {
		switch arg.splatKind {
		case 1:
			b.opaqueKw = true
		case 2:
			b.posOpaque = true
			sawPosSplat = true
		default:
			if arg.keyword != "" {
				keywords[arg.keyword] = arg
			} else if !sawPosSplat {
				positional = append(positional, arg)
			}
		}
	}
	hasVarArgs, hasVarKw := false, false
	for _, spec := range params {
		if spec.isArgs {
			hasVarArgs = true
		}
		if spec.isKwargs {
			hasVarKw = true
		}
	}
	posIdx := 0
	matchedKeywords := make(map[string]bool)
	for _, spec := range params {
		if spec.isArgs || spec.isKwargs {
			continue
		}
		var bound bool
		var chosen evaluatedCallArg
		if arg, ok := keywords[spec.name]; ok {
			chosen, bound = arg, true
			matchedKeywords[spec.name] = true
		} else if !spec.kwOnly && posIdx < len(positional) {
			chosen, bound = positional[posIdx], true
			posIdx++
		}
		if bound {
			b.values[spec.name] = chosen.value
			if chosen.hasServer {
				b.hasServer[spec.name] = true
				b.servers[spec.name] = chosen.origin
			}
			continue
		}
		if b.opaqueKw || (b.posOpaque && !spec.kwOnly) {
			b.values[spec.name] = resolvedMeta{kind: resolvedUnknown}
			continue
		}
		if spec.hasDefault {
			b.values[spec.name] = r.evalExpr(spec.defaultExpr, resolvedEnv{}, depth+1, seen)
			continue
		}
		b.valid = false
	}
	if posIdx < len(positional) && !hasVarArgs {
		b.valid = false
	}
	if hasVarKw {
		for _, spec := range params {
			if !spec.isKwargs {
				continue
			}
			extra := make(map[string]resolvedMeta)
			for k, arg := range keywords {
				if !matchedKeywords[k] {
					extra[k] = arg.value
				}
			}
			b.kwargs[spec.name] = extra
			b.kwOpaque[spec.name] = b.opaqueKw
		}
	} else {
		for k := range keywords {
			if !matchedKeywords[k] {
				b.valid = false
			}
		}
	}
	return b
}

func (r *factoryResolver) evalExpr(expr metaExpr, env resolvedEnv, depth int, seen map[summaryRef]bool) resolvedMeta {
	if depth > maxPropDepth || r.budget == nil || *r.budget < 0 {
		return resolvedMeta{kind: resolvedUnknown}
	}
	*r.budget -= 8
	if *r.budget < 0 {
		return resolvedMeta{kind: resolvedUnknown}
	}
	switch expr.kind {
	case metaString:
		return resolvedMeta{kind: resolvedString, str: expr.str}
	case metaBool:
		return resolvedMeta{kind: resolvedBool, b: expr.b}
	case metaNone:
		return resolvedMeta{kind: resolvedNone}
	case metaParam:
		if v, ok := env.values[expr.param]; ok {
			return v
		}
		return resolvedMeta{kind: resolvedUnknown}
	case metaParamAttr:
		v, ok := env.values[expr.param]
		if !ok || v.kind != resolvedKindAnnotation || v.ann == nil || v.ann.opaque {
			return resolvedMeta{kind: resolvedUnknown}
		}
		switch expr.attr {
		case "title":
			if v.ann.title != nil {
				return resolvedMeta{kind: resolvedString, str: *v.ann.title}
			}
			if v.ann.titleOpaque {
				return resolvedMeta{kind: resolvedUnknown}
			}
			return resolvedMeta{kind: resolvedNone}
		case "readOnlyHint", "read_only_hint":
			return metaBoolPointerResult(v.ann.readOnly, v.ann.readOnlyOpaque)
		case "destructiveHint", "destructive_hint":
			return metaBoolPointerResult(v.ann.destructive, v.ann.destructiveOpaque)
		case "openWorldHint", "open_world_hint":
			return metaBoolPointerResult(v.ann.openWorld, v.ann.openWorldOpaque)
		}
		return resolvedMeta{kind: resolvedUnknown}
	case metaConst:
		m := r.modules[expr.file]
		if m == nil || expr.constExpr == nil {
			return resolvedMeta{kind: resolvedUnknown}
		}
		if s := m.evalConstString(r.modules, expr.constExpr); s != nil {
			return resolvedMeta{kind: resolvedString, str: *s}
		}
		return resolvedMeta{kind: resolvedUnknown}
	case metaHelperCall:
		helper, _ := resolveAnnotationHelperSummary(r.modules, expr.ref, 0, r.budget)
		if helper == nil || seen[expr.ref] || depth >= maxPropDepth {
			return resolvedMeta{kind: resolvedUnknown}
		}
		seen[expr.ref] = true
		defer delete(seen, expr.ref)
		callArgs := r.evalCallArgs(expr.args, env, depth+1, seen)
		bind := r.bindParams(helper.params, callArgs, depth+1, seen)
		if !bind.valid {
			return resolvedMeta{kind: resolvedUnknown}
		}
		ann := r.evalAnnotationArgs(helper.toolArgs, bind, depth+1, seen)
		return resolvedMeta{kind: resolvedKindAnnotation, ann: ann}
	case metaAnnotationsCtor:
		callArgs := r.evalCallArgs(expr.args, env, depth+1, seen)
		ann := &resolvedAnnotation{}
		for _, arg := range callArgs {
			switch {
			case arg.splatKind != 0:
				ann.opaque = true
			case arg.keyword != "":
				applyAnnotationField(ann, arg.keyword, arg.value)
			}
		}
		return resolvedMeta{kind: resolvedKindAnnotation, ann: ann}
	}
	return resolvedMeta{kind: resolvedUnknown}
}

func metaBoolPointerResult(p *bool, opaque bool) resolvedMeta {
	if p != nil {
		return resolvedMeta{kind: resolvedBool, b: *p}
	}
	if opaque {
		return resolvedMeta{kind: resolvedUnknown}
	}
	return resolvedMeta{kind: resolvedNone}
}

func applyAnnotationField(ann *resolvedAnnotation, key string, val resolvedMeta) {
	if ann == nil {
		return
	}
	applyBool := func(dst **bool, opaque *bool) {
		switch val.kind {
		case resolvedBool:
			v := val.b
			*dst = &v
		case resolvedNone:
		default:
			*opaque = true
		}
	}
	switch key {
	case "title":
		switch val.kind {
		case resolvedString:
			s := val.str
			ann.title = &s
		case resolvedNone:
		default:
			ann.titleOpaque = true
		}
	case "readOnlyHint", "read_only_hint":
		applyBool(&ann.readOnly, &ann.readOnlyOpaque)
	case "destructiveHint", "destructive_hint":
		applyBool(&ann.destructive, &ann.destructiveOpaque)
	case "openWorldHint", "open_world_hint":
		applyBool(&ann.openWorld, &ann.openWorldOpaque)
	}
}

func (r *factoryResolver) evalAnnotationArgs(toolArgs []factoryToolArg, bind paramBindings, depth int, seen map[summaryRef]bool) *resolvedAnnotation {
	ann := &resolvedAnnotation{}
	env := resolvedEnv{values: bind.values, kwValues: bind.kwargs, kwOpaque: bind.kwOpaque}
	for _, arg := range toolArgs {
		if arg.splatKw {
			if arg.splatParam != "" {
				if env.kwOpaque[arg.splatParam] {
					ann.opaque = true
					continue
				}
				kwMap := env.kwValues[arg.splatParam]
				for _, k := range slices.Sorted(maps.Keys(kwMap)) {
					applyAnnotationField(ann, k, kwMap[k])
				}
			} else if arg.splatUnknown {
				ann.opaque = true
			}
			continue
		}
		if arg.splatList {
			ann.opaque = true
			continue
		}
		val := r.evalExpr(arg.value, env, depth+1, seen)
		if arg.keyword != "" {
			applyAnnotationField(ann, arg.keyword, val)
		} else {
			ann.opaque = true
		}
	}
	return ann
}

func (r *factoryResolver) evalFactoryToolArgs(summary *decoratorFactorySummary, bind paramBindings, depth int, seen map[summaryRef]bool) (map[string]resolvedMeta, bool) {
	eff := make(map[string]resolvedMeta)
	env := resolvedEnv{values: bind.values, kwValues: bind.kwargs, kwOpaque: bind.kwOpaque}
	opaque := false
	for _, arg := range summary.toolArgs {
		if arg.splatKw {
			if arg.splatParam == "" {
				opaque = true
				continue
			}
			if env.kwOpaque[arg.splatParam] {
				opaque = true
				continue
			}
			kwMap := env.kwValues[arg.splatParam]
			for _, k := range slices.Sorted(maps.Keys(kwMap)) {
				eff[k] = kwMap[k]
			}
			continue
		}
		if arg.splatList {
			opaque = true
			continue
		}
		val := r.evalExpr(arg.value, env, depth+1, seen)
		if arg.keyword != "" {
			eff[arg.keyword] = val
		} else if arg.positionalOrd == 0 {
			eff["name"] = val
		}
	}
	return eff, opaque
}

type factoryToolMetadata struct {
	name                  *string
	nameGap               bool
	desc                  *string
	descResolved          bool
	title                 *string
	titleOpaque           bool
	annotationTitleOpaque bool
	annotations           model.Annotations
	gaps                  []string
}

func buildFactoryMetadata(handler *functionSummary, eff map[string]resolvedMeta, opaqueKw, callsiteKwOpaque, acceptsKw bool) factoryToolMetadata {
	meta := factoryToolMetadata{descResolved: true}
	kwOpaque := opaqueKw || (callsiteKwOpaque && acceptsKw)
	if v, ok := eff["name"]; ok && v.kind != resolvedNone {
		if v.kind == resolvedString {
			s := v.str
			meta.name = &s
		} else {
			meta.nameGap = true
		}
	} else if opaqueKw || callsiteKwOpaque {
		meta.nameGap = true
	} else if handler != nil {
		s := handler.name
		meta.name = &s
	}

	descVal, hasDesc := eff["description"]
	switch {
	case hasDesc && descVal.kind == resolvedNone:
		inheritFactoryDoc(handler, &meta)
	case hasDesc && descVal.kind == resolvedString:
		s := descVal.str
		meta.desc = &s
	case hasDesc:
		meta.descResolved = false
		meta.gaps = append(meta.gaps, "description")
	case kwOpaque:
		meta.descResolved = false
		meta.gaps = append(meta.gaps, "description")
	default:
		inheritFactoryDoc(handler, &meta)
	}

	if v, ok := eff["title"]; ok {
		switch v.kind {
		case resolvedNone:
		case resolvedString:
			s := v.str
			meta.title = &s
		default:
			meta.titleOpaque = true
			meta.gaps = append(meta.gaps, "title")
		}
	} else if kwOpaque {
		meta.titleOpaque = true
	}

	var ann *resolvedAnnotation
	annPresent := false
	annOpaque := false
	if v, ok := eff["annotations"]; ok && v.kind != resolvedNone {
		annPresent = true
		if v.kind == resolvedKindAnnotation && v.ann != nil {
			ann = v.ann
			if ann.opaque {
				annOpaque = true
			}
		} else {
			annOpaque = true
		}
	}
	hasSplat := kwOpaque
	opaqueAll := hasSplat || annOpaque || (annPresent && ann == nil)
	if opaqueAll {
		meta.annotationTitleOpaque = true
	} else if ann != nil {
		if ann.title != nil {
			s := *ann.title
			meta.annotations.Title = &s
		} else if ann.titleOpaque {
			meta.annotationTitleOpaque = true
			meta.gaps = append(meta.gaps, "annotation:title")
		}
	}
	hintKeys := []string{"readOnlyHint", "destructiveHint", "openWorldHint"}
	hintSnake := []string{"read_only_hint", "destructive_hint", "open_world_hint"}
	for i, key := range hintKeys {
		if opaqueAll {
			meta.gaps = append(meta.gaps, "annotation:"+key)
			continue
		}
		outer, hasOuter := resolvedMeta{}, false
		if v, ok := eff[key]; ok {
			outer, hasOuter = v, true
		} else if v, ok := eff[hintSnake[i]]; ok {
			outer, hasOuter = v, true
		}
		if hasOuter {
			switch outer.kind {
			case resolvedNone:
			case resolvedBool:
				b := outer.b
				setFactoryHint(&meta.annotations, i, &b)
			default:
				meta.gaps = append(meta.gaps, "annotation:"+key)
			}
			continue
		}
		if ann == nil {
			continue
		}
		var val *bool
		var opaque bool
		switch i {
		case 0:
			val, opaque = ann.readOnly, ann.readOnlyOpaque
		case 1:
			val, opaque = ann.destructive, ann.destructiveOpaque
		case 2:
			val, opaque = ann.openWorld, ann.openWorldOpaque
		}
		if opaque {
			meta.gaps = append(meta.gaps, "annotation:"+key)
		} else if val != nil {
			b := *val
			setFactoryHint(&meta.annotations, i, &b)
		}
	}
	return meta
}

func inheritFactoryDoc(handler *functionSummary, meta *factoryToolMetadata) {
	if handler == nil {
		return
	}
	if handler.doc != nil {
		meta.desc = handler.doc
		meta.descResolved = true
	} else if !handler.docResolved {
		meta.descResolved = false
		meta.gaps = append(meta.gaps, "description")
	}
}

func setFactoryHint(ann *model.Annotations, idx int, val *bool) {
	switch idx {
	case 0:
		ann.ReadOnlyHint = val
	case 1:
		ann.DestructiveHint = val
	case 2:
		ann.OpenWorldHint = val
	}
}

func applyDecoratorFactories(ctx context.Context, modules map[string]*moduleSummary) {
	if len(modules) == 0 {
		return
	}
	type factoryKey struct {
		file string
		id   uint64
	}
	usedFactories := make(map[factoryKey]bool)
	for _, file := range slices.Sorted(maps.Keys(modules)) {
		mod := modules[file]
		if mod == nil || len(mod.pendingFactoryTools) == 0 {
			continue
		}
		for i := range mod.pendingFactoryTools {
			p := mod.pendingFactoryTools[i]
			if p.handler == nil {
				continue
			}
			tmpBudget := mod.remaining
			if targetFile, id, ok := resolveDecoratorFactoryTarget(modules, p.factory, 0, &tmpBudget); ok {
				usedFactories[factoryKey{file: targetFile, id: id}] = true
			}
		}
	}
	for _, file := range slices.Sorted(maps.Keys(modules)) {
		mod := modules[file]
		if mod == nil {
			continue
		}
		for _, cand := range mod.factoryGapCandidates {
			if usedFactories[factoryKey{file: cand.ownerFile, id: cand.ownerID}] {
				continue
			}
			if mod.allowExpansion(64 + len(mod.path)) {
				mod.registrations = append(mod.registrations, cand.gap)
			}
		}
	}
	for _, file := range slices.Sorted(maps.Keys(modules)) {
		mod := modules[file]
		if mod == nil || len(mod.pendingFactoryTools) == 0 {
			continue
		}
		for i := range mod.pendingFactoryTools {
			if ctx.Err() != nil || mod.remaining < 0 {
				return
			}
			p := mod.pendingFactoryTools[i]
			if p.handler == nil {
				continue
			}
			budget := &mod.remaining
			summary, summaryFile := resolveFactorySummary(modules, p.factory, 0, budget)
			if summary == nil {
				continue
			}
			resolver := factoryResolver{modules: modules, budget: budget}
			seen := make(map[summaryRef]bool)
			callArgs := resolver.evalCallArgs(p.args, resolvedEnv{}, 0, seen)
			bind := resolver.bindParams(summary.params, callArgs, 0, seen)
			if !bind.valid {
				continue
			}
			eff, templateOpaque := resolver.evalFactoryToolArgs(summary, bind, 0, seen)
			acceptsKw := false
			for _, sp := range summary.params {
				if sp.isKwargs {
					acceptsKw = true
					break
				}
			}
			meta := buildFactoryMetadata(p.handler, eff, templateOpaque, p.kwargsOpaque || bind.opaqueKw, acceptsKw)

			var origin serverOrigin
			if summary.receiverParam != "" {
				if !bind.hasServer[summary.receiverParam] {
					continue
				}
				origin = bind.servers[summary.receiverParam]
			} else {
				origin = summary.receiver
				if (origin.kind == originParam || origin.kind == originParamProp) && summaryFile != mod.path {
					continue
				}
			}
			if origin.kind == originParamProp || origin.kind == originNone {
				continue
			}
			cost := 128 + p.handler.metadataBytes
			if meta.name != nil {
				cost += len(*meta.name)
			}
			if meta.desc != nil {
				cost += len(*meta.desc)
			}
			if meta.title != nil {
				cost += len(*meta.title)
			}
			if !mod.allowExpansion(cost) {
				continue
			}
			tool := registration{
				ToolFact: model.ToolFact{
					SourceLocation:        p.handler.location,
					DeclaredDescription:   meta.desc,
					DescriptionResolved:   meta.descResolved,
					Annotations:           meta.annotations,
					DeclaredTitle:         meta.title,
					TitleOpaque:           meta.titleOpaque,
					AnnotationTitleOpaque: meta.annotationTitleOpaque,
					Parameters:            slices.Clone(p.handler.params),
				},
				name: meta.name,
				gaps: meta.gaps,
				body: p.handler.body,
			}
			if meta.name != nil {
				tool.Name = *meta.name
			}
			tool.parameterGaps()
			if meta.nameGap {
				tool.name = nil
				tool.Name = ""
				listingGap(&mod.registrations, &p.site, "computed_name")
			}
			if p.loop {
				tool.name = nil
				tool.Name = ""
				listingGap(&mod.registrations, &p.site, "loop_registration")
			}
			if origin.kind == originConcrete {
				if origin.role != fastServer || origin.instance == (serverInstanceKey{}) {
					continue
				}
				tool.serverKey = origin.instance
				mod.tools = append(mod.tools, tool)
				mod.materializedTools = true
				continue
			}
			mod.deferredTools = append(mod.deferredTools, deferredToolReg{
				origin: origin,
				site:   p.site,
				reg:    tool,
			})
		}
	}
}
