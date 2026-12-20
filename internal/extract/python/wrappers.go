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
		found := false
		f.fallbackWalk(fn.ChildByFieldName("body"), func(n *sitter.Node) {
			if found || n == nil {
				return
			}
			switch n.Kind() {
			case "call":
				if f.wrapperCallToolMethod(info, n, recv) != "" {
					found = true
				}
			case "return_statement":
				for expr := range children(n) {
					if f.referencesWrapperToolMethod(info, expr, recv) {
						found = true
						return
					}
				}
			}
		})
		if found {
			info.toolMethods[name] = true
		}
	}
	return info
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
// wrapper function, never a concrete handler declared at the call site.
func (f *sourceFile) isWrapperTemplateHandler(call, ref *sitter.Node, env *scope) bool {
	if call == nil || ref == nil || ref.Kind() != "identifier" || f.enclosingWrapperClass(call) == nil {
		return false
	}
	b := env.lookup(f.text(ref))
	if b.parameter && b.owner != nil {
		return true
	}
	return b.fn != nil && b.fn.node != nil && f.functionNestedInFunction(b.fn.node)
}

func (f *sourceFile) referencesWrapperToolMethod(info *fastWrapperClass, n *sitter.Node, receiver string) bool {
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
			_, ok := info.toolAliases[attrName]
			return ok
		}
		if obj.Kind() == "attribute" {
			base := obj.ChildByFieldName("object")
			baseAttr := obj.ChildByFieldName("attribute")
			if base != nil && base.Kind() == "identifier" && f.text(base) == receiver && baseAttr != nil && info.mcpFields[f.text(baseAttr)] {
				return attrName == "tool" || attrName == "mcp_tool" || attrName == "add_tool"
			}
		}
	case "call":
		return f.wrapperCallToolMethod(info, n, receiver) != ""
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
