package python

import (
	sitter "github.com/tree-sitter/go-tree-sitter"
)

// fastWrapperClass captures structural evidence that a class composes a
// FastMCP instance instead of inheriting from it. Recognition is purely
// structural: no wrapper class or forwarding-method names are special-cased.
type fastWrapperClass struct {
	mcpFields   map[string]bool
	toolAliases map[string]string
	toolMethods map[string]bool
}

func (w *fastWrapperClass) toolMethod(name string) bool {
	return w != nil && w.toolMethods[name]
}

func (f *sourceFile) classMethodNode(stmt *sitter.Node) (*sitter.Node, bool) {
	if stmt == nil {
		return nil, false
	}
	decorated := stmt.Kind() == "decorated_definition"
	if decorated {
		stmt = stmt.ChildByFieldName("definition")
	}
	if stmt == nil || stmt.Kind() != "function_definition" {
		return nil, false
	}
	return stmt, decorated
}

func (f *sourceFile) methodReceiverName(fn *sitter.Node) string {
	if fn == nil {
		return ""
	}
	for param := range children(fn.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		}
		if ident := parameterName(param); ident != nil {
			return f.text(ident)
		}
		return ""
	}
	return ""
}

// functionParamNames returns the named parameters of fnNode. Methods skip
// their receiver parameter.
func (f *sourceFile) functionParamNames(fnNode *sitter.Node, skipReceiver bool) map[string]bool {
	params := make(map[string]bool)
	if fnNode == nil {
		return params
	}
	first := true
	for param := range children(fnNode.ChildByFieldName("parameters")) {
		switch param.Kind() {
		case "positional_separator", "keyword_separator":
			continue
		}
		ident := parameterName(param)
		if ident == nil {
			continue
		}
		if first {
			first = false
			if skipReceiver {
				continue
			}
		}
		params[f.text(ident)] = true
	}
	return params
}

// enclosingFunctionParams collects parameter names of functions enclosing n,
// stopping at stop when non-nil or at a class boundary. Method receivers are
// not callable forwarding targets.
func (f *sourceFile) enclosingFunctionParams(n, stop *sitter.Node) map[string]bool {
	params := make(map[string]bool)
	for depth, p := 0, n; p != nil && depth < maxDepth; depth, p = depth+1, p.Parent() {
		if p.Kind() == "class_definition" {
			break
		}
		if p.Kind() == "function_definition" {
			skip := f.methodClass(p) != nil
			for name := range f.functionParamNames(p, skip) {
				params[name] = true
			}
		}
		if stop != nil && p.Id() == stop.Id() {
			break
		}
	}
	return params
}

func (f *sourceFile) wrapsDecoratorArg(decorator *sitter.Node) *sitter.Node {
	expr := firstChild(decorator)
	for depth := 0; expr != nil && expr.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		expr = firstChild(expr)
	}
	if expr == nil || expr.Kind() != "call" {
		return nil
	}
	callee := expr.ChildByFieldName("function")
	if callee == nil {
		return nil
	}
	switch callee.Kind() {
	case "identifier":
		if f.text(callee) != "wraps" {
			return nil
		}
	case "attribute":
		if f.text(callee.ChildByFieldName("attribute")) != "wraps" {
			return nil
		}
	default:
		return nil
	}
	args := expr.ChildByFieldName("arguments")
	if kw := f.keyword(args, "wrapped"); kw != nil {
		return kw
	}
	return firstChild(args)
}

// nestedFunctionForwardsParam reports whether a nested function structurally
// wraps or invokes a parameter of an enclosing function.
func (f *sourceFile) nestedFunctionForwardsParam(fnNode *sitter.Node) bool {
	if fnNode == nil || fnNode.Kind() != "function_definition" {
		return false
	}
	enclosing := f.enclosingFunctionParams(fnNode.Parent(), nil)
	if len(enclosing) == 0 {
		return false
	}
	if parent := fnNode.Parent(); parent != nil && parent.Kind() == "decorated_definition" {
		for dec := range children(parent) {
			if dec.Kind() != "decorator" {
				continue
			}
			arg := f.wrapsDecoratorArg(dec)
			for depth := 0; arg != nil && arg.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
				arg = firstChild(arg)
			}
			if arg != nil && arg.Kind() == "identifier" && enclosing[f.text(arg)] {
				return true
			}
		}
	}
	found := false
	f.fallbackWalk(fnNode.ChildByFieldName("body"), func(n *sitter.Node) {
		if found || n == nil || n.Kind() != "call" {
			return
		}
		callee := n.ChildByFieldName("function")
		for depth := 0; callee != nil && callee.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
			callee = firstChild(callee)
		}
		if callee != nil && callee.Kind() == "identifier" && enclosing[f.text(callee)] {
			found = true
		}
	})
	return found
}

func (f *sourceFile) methodNestedFunctions(method *sitter.Node) map[string][]*sitter.Node {
	nested := make(map[string][]*sitter.Node)
	body := method.ChildByFieldName("body")
	if body == nil {
		return nested
	}
	f.fallbackWalk(body, func(n *sitter.Node) {
		if n == nil || n.Kind() != "function_definition" {
			return
		}
		for p := n.Parent(); p != nil && p.Id() != method.Id(); p = p.Parent() {
			if p.Kind() == "class_definition" {
				return
			}
		}
		name := f.text(n.ChildByFieldName("name"))
		if name != "" {
			nested[name] = append(nested[name], n)
		}
	})
	return nested
}

// detectFastWrapperClass inspects __init__ assignments and instance methods
// while the class CST is open. It returns nil for ordinary classes.
func (f *sourceFile) detectFastWrapperClass(classNode *sitter.Node, env *scope) *fastWrapperClass {
	if classNode == nil || env == nil {
		return nil
	}
	var initializer *sitter.Node
	var methods []*sitter.Node
	for stmt := range children(classNode.ChildByFieldName("body")) {
		fn, decorated := f.classMethodNode(stmt)
		if fn == nil {
			continue
		}
		if decorated {
			if kind := f.methodDecoratorKind(stmt, env); kind == "staticmethod" || kind == "classmethod" {
				continue
			}
		}
		if f.text(fn.ChildByFieldName("name")) == "__init__" {
			initializer = fn
		}
		methods = append(methods, fn)
	}
	if initializer == nil {
		return nil
	}
	receiver := f.methodReceiverName(initializer)
	if receiver == "" {
		return nil
	}
	info := &fastWrapperClass{
		mcpFields:   make(map[string]bool),
		toolAliases: make(map[string]string),
		toolMethods: make(map[string]bool),
	}
	for stmt := range children(initializer.ChildByFieldName("body")) {
		if stmt.Kind() != "expression_statement" {
			continue
		}
		assign := firstChild(stmt)
		if assign == nil || assign.Kind() != "assignment" {
			continue
		}
		left := assign.ChildByFieldName("left")
		right := assign.ChildByFieldName("right")
		if left == nil || right == nil || left.Kind() != "attribute" {
			continue
		}
		obj := left.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" || f.text(obj) != receiver {
			continue
		}
		attr := f.text(left.ChildByFieldName("attribute"))
		if attr == "" {
			continue
		}
		switch right.Kind() {
		case "call":
			callee := right.ChildByFieldName("function")
			if callee == nil {
				continue
			}
			kind := f.namedServer(f.text(callee), env)
			if kind == unknownServer {
				kind = f.serverValue(right, env).serverKind()
			}
			if kind == fastServer {
				info.mcpFields[attr] = true
			}
		case "attribute":
			base := right.ChildByFieldName("object")
			if base == nil || base.Kind() != "attribute" {
				continue
			}
			baseObj := base.ChildByFieldName("object")
			if baseObj == nil || baseObj.Kind() != "identifier" || f.text(baseObj) != receiver {
				continue
			}
			if !info.mcpFields[f.text(base.ChildByFieldName("attribute"))] {
				continue
			}
			switch method := f.text(right.ChildByFieldName("attribute")); method {
			case "tool", "mcp_tool", "add_tool":
				info.toolAliases[attr] = method
			}
		}
	}
	if len(info.mcpFields) == 0 {
		return nil
	}
	for _, fn := range methods {
		name := f.text(fn.ChildByFieldName("name"))
		if name == "__init__" {
			continue
		}
		recv := f.methodReceiverName(fn)
		if recv == "" {
			continue
		}
		if f.methodForwardsWrapperTool(info, fn, recv) {
			info.toolMethods[name] = true
		}
	}
	return info
}

func (f *sourceFile) callableParamAt(identNode, method *sitter.Node) bool {
	if identNode == nil || method == nil {
		return false
	}
	return f.enclosingFunctionParams(identNode, method)[f.text(identNode)]
}

func (f *sourceFile) registeredWrapperCallable(info *fastWrapperClass, call *sitter.Node, receiver string) *sitter.Node {
	if call == nil || receiver == "" || f.wrapperCallToolMethod(info, call, receiver) == "" {
		return nil
	}
	callee := call.ChildByFieldName("function")
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	if callee != nil && callee.Kind() == "call" {
		// Outer call in `self._mcp.tool(...)(handler)`.
		return firstChild(args)
	}
	if kw := f.keyword(args, "fn"); kw != nil {
		return kw
	}
	first := firstChild(args)
	if first != nil && first.Kind() == "keyword_argument" {
		return nil
	}
	return first
}

// methodForwardsWrapperTool recognizes decorator or registration forwarders.
// Concrete handlers declared inside the method are not forwarders.
func (f *sourceFile) methodForwardsWrapperTool(info *fastWrapperClass, fn *sitter.Node, receiver string) bool {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	nested := f.methodNestedFunctions(fn)
	returned := false
	registered := false
	f.fallbackWalk(body, func(n *sitter.Node) {
		if n == nil || returned || registered {
			return
		}
		switch n.Kind() {
		case "return_statement":
			for expr := range children(n) {
				if f.referencesWrapperToolDecorator(info, expr, receiver) {
					returned = true
					return
				}
			}
		case "call":
			arg := f.registeredWrapperCallable(info, n, receiver)
			for depth := 0; arg != nil && arg.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
				arg = firstChild(arg)
			}
			if arg == nil || arg.Kind() != "identifier" {
				return
			}
			if f.callableParamAt(arg, fn) {
				registered = true
				return
			}
			for _, nestedFn := range nested[f.text(arg)] {
				if f.nestedFunctionForwardsParam(nestedFn) {
					registered = true
					return
				}
			}
		}
	})
	return returned || registered
}

func (f *sourceFile) enclosingWrapperClass(n *sitter.Node) *fastWrapperClass {
	for p := n; p != nil; p = p.Parent() {
		if p.Kind() == "class_definition" {
			return f.wrapperClasses[p.Id()]
		}
	}
	return nil
}

func (f *sourceFile) functionNestedInFunction(fn *sitter.Node) bool {
	if fn == nil {
		return false
	}
	for p := fn.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "function_definition", "lambda":
			return true
		case "class_definition":
			return false
		}
	}
	return false
}

// isWrapperTemplateHandler identifies generic forwarding code inside a
// composition wrapper: the registered callable is a parameter or a local
// wrapper function that forwards an enclosing parameter, never a concrete
// handler declared at the call site.
func (f *sourceFile) isWrapperTemplateHandler(call, ref *sitter.Node, env *scope) bool {
	if call == nil || ref == nil || ref.Kind() != "identifier" || f.enclosingWrapperClass(call) == nil {
		return false
	}
	b := env.lookup(f.text(ref))
	if b.parameter && b.owner != nil {
		return true
	}
	return b.fn != nil && b.fn.node != nil && f.functionNestedInFunction(b.fn.node) && f.nestedFunctionForwardsParam(b.fn.node)
}

func (f *sourceFile) referencesWrapperToolDecorator(info *fastWrapperClass, n *sitter.Node, receiver string) bool {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil || receiver == "" {
		return false
	}
	switch n.Kind() {
	case "attribute":
		obj := n.ChildByFieldName("object")
		attr := n.ChildByFieldName("attribute")
		if obj == nil || attr == nil {
			return false
		}
		attrName := f.text(attr)
		if obj.Kind() == "identifier" && f.text(obj) == receiver {
			method, ok := info.toolAliases[attrName]
			return ok && method != "add_tool"
		}
		if obj.Kind() == "attribute" {
			base := obj.ChildByFieldName("object")
			baseAttr := obj.ChildByFieldName("attribute")
			if base != nil && base.Kind() == "identifier" && f.text(base) == receiver && baseAttr != nil && info.mcpFields[f.text(baseAttr)] {
				return attrName == "tool" || attrName == "mcp_tool"
			}
		}
	case "call":
		method := f.wrapperCallToolMethod(info, n, receiver)
		return method == "tool" || method == "mcp_tool"
	}
	return false
}

func (f *sourceFile) wrapperCallToolMethod(info *fastWrapperClass, call *sitter.Node, receiver string) string {
	if call == nil || receiver == "" {
		return ""
	}
	callee := call.ChildByFieldName("function")
	for callee != nil && callee.Kind() == "call" {
		callee = callee.ChildByFieldName("function")
	}
	if callee == nil || callee.Kind() != "attribute" {
		return ""
	}
	attr := callee.ChildByFieldName("attribute")
	obj := callee.ChildByFieldName("object")
	if attr == nil || obj == nil {
		return ""
	}
	attrName := f.text(attr)
	if obj.Kind() == "identifier" && f.text(obj) == receiver {
		if method, ok := info.toolAliases[attrName]; ok {
			return method
		}
	}
	if obj.Kind() == "attribute" {
		base := obj.ChildByFieldName("object")
		baseAttr := obj.ChildByFieldName("attribute")
		if base != nil && base.Kind() == "identifier" && f.text(base) == receiver && baseAttr != nil && info.mcpFields[f.text(baseAttr)] {
			switch attrName {
			case "tool", "mcp_tool", "add_tool":
				return attrName
			}
		}
	}
	return ""
}
