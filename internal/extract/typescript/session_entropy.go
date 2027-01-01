package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// inspectTSSessionIDGenerator checks the StreamableHTTPServerTransport
// sessionIdGenerator option for non-cryptographic generators.
func (f *sourceFile) inspectTSSessionIDGenerator(id uintptr, optionsNode *sitter.Node, env *scope) {
	if id == 0 || optionsNode == nil || f.remaining < 0 {
		return
	}
	obj := f.object(f.constantValue(optionsNode))
	gen := obj.values["sessionIdGenerator"]
	if gen == nil {
		return
	}
	if !f.tsSessionGeneratorWeak(gen, env, 0, make(map[uintptr]bool)) {
		return
	}
	f.transports.Options(id).WeakSessionIDGenerator = true
}

func (f *sourceFile) tsSessionGeneratorWeak(expr *sitter.Node, env *scope, depth int, seen map[uintptr]bool) bool {
	if expr == nil || depth > 2 || f.remaining < 0 {
		return false
	}
	return f.tsScanSessionGeneratorNode(expr, env, depth, seen, true, 0)
}

func (f *sourceFile) tsScanSessionGeneratorNode(n *sitter.Node, env *scope, depth int, seen map[uintptr]bool, resolveCallback bool, steps int) bool {
	if n == nil || depth > 2 || steps > 4096 || f.remaining < 0 {
		return false
	}
	f.remaining--
	if f.remaining < 0 {
		return false
	}
	steps++
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	if resolveCallback {
		if fn := f.tsSessionCallbackFunction(u, env); fn != nil {
			return f.tsScanSessionGeneratorFunction(fn, env, depth, seen, steps)
		}
	}
	switch u.Kind() {
	case "call_expression":
		if f.tsWeakSessionCall(u, env) {
			return true
		}
		if depth < 2 {
			fn := unwrapExpr(u.ChildByFieldName("function"))
			if kind(fn) == "identifier" {
				b := f.reference(fn, env)
				if b.handler != nil && !seen[b.handler.Id()] {
					if f.tsScanSessionGeneratorFunction(b.handler, env, depth+1, seen, steps) {
						return true
					}
				} else if b.constant != nil {
					if helper := unwrapExpr(b.constant); isFunction(helper) && !seen[helper.Id()] {
						if f.tsScanSessionGeneratorFunction(helper, env, depth+1, seen, steps) {
							return true
						}
					}
				}
			}
		}
	case "member_expression":
		if f.tsWeakSessionMember(u, env) {
			return true
		}
	case "new_expression":
		if f.tsIsDateExpr(u) {
			return true
		}
	case "update_expression":
		op := f.text(u.ChildByFieldName("operator"))
		if op == "" {
			raw := strings.TrimSpace(f.text(u))
			if strings.Contains(raw, "++") {
				op = "++"
			}
		}
		if op == "++" {
			if arg := unwrapExpr(u.ChildByFieldName("argument")); kind(arg) == "identifier" && f.tsRootScopedIdentifier(f.text(arg), env) {
				return true
			}
		}
	case "augmented_assignment_expression", "assignment_expression":
		if f.tsRootCounterIncrement(u, env) {
			return true
		}
	}
	for child := range children(u) {
		if f.tsScanSessionGeneratorNode(child, env, depth, seen, false, steps) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsScanSessionGeneratorFunction(fn *sitter.Node, env *scope, depth int, seen map[uintptr]bool, steps int) bool {
	if fn == nil || depth > 2 || seen[fn.Id()] || f.remaining < 0 {
		return false
	}
	seen[fn.Id()] = true
	body := fn.ChildByFieldName("body")
	if body == nil {
		body = fn
	}
	return f.tsScanSessionGeneratorNode(body, env, depth, seen, false, steps)
}

func (f *sourceFile) tsSessionCallbackFunction(expr *sitter.Node, env *scope) *sitter.Node {
	u := unwrapExpr(expr)
	if u == nil {
		return nil
	}
	if isFunction(u) {
		return u
	}
	if kind(u) != "identifier" && kind(u) != "shorthand_property_identifier" {
		return nil
	}
	b := f.reference(u, env)
	if b.handler != nil {
		return b.handler
	}
	if b.constant != nil {
		if fn := unwrapExpr(b.constant); isFunction(fn) {
			return fn
		}
	}
	return nil
}

func (f *sourceFile) tsWeakSessionCall(call *sitter.Node, env *scope) bool {
	fn := unwrapExpr(call.ChildByFieldName("function"))
	switch kind(fn) {
	case "member_expression":
		if f.tsWeakSessionMember(fn, env) {
			return true
		}
		prop := f.text(fn.ChildByFieldName("property"))
		obj := unwrapExpr(fn.ChildByFieldName("object"))
		if (prop == "getTime" || prop == "valueOf") && f.tsIsDateExpr(obj) {
			return true
		}
	case "identifier":
		name := f.text(fn)
		lower := strings.ToLower(name)
		if lower == "uuidv1" || lower == "uuidv1hex" {
			return true
		}
		b := f.reference(fn, env)
		if strings.HasSuffix(strings.ToLower(b.qualified), ".v1") && strings.Contains(strings.ToLower(b.qualified), "uuid") {
			return true
		}
		if b.importedName == "v1" && (lower == "v1" || lower == "uuidv1" || lower == "uuid_v1") {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsWeakSessionMember(n *sitter.Node, env *scope) bool {
	if kind(n) != "member_expression" {
		return false
	}
	prop := f.text(n.ChildByFieldName("property"))
	obj := unwrapExpr(n.ChildByFieldName("object"))
	if prop == "random" && kind(obj) == "identifier" && f.text(obj) == "Math" {
		return true
	}
	if prop == "now" && kind(obj) == "identifier" && f.text(obj) == "Date" {
		return true
	}
	if prop == "v1" {
		if kind(obj) == "identifier" {
			if f.text(obj) == "uuid" {
				return true
			}
			if env != nil {
				if ref := f.reference(obj, env); ref.qualified != "" && strings.Contains(strings.ToLower(ref.qualified), "uuid") {
					return true
				}
			}
		}
	}
	return false
}

func (f *sourceFile) tsIsDateExpr(n *sitter.Node) bool {
	u := unwrapExpr(n)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "new_expression":
		ctor := unwrapExpr(u.ChildByFieldName("constructor"))
		return kind(ctor) == "identifier" && f.text(ctor) == "Date"
	case "call_expression":
		fn := unwrapExpr(u.ChildByFieldName("function"))
		return kind(fn) == "identifier" && f.text(fn) == "Date"
	}
	return false
}

func (f *sourceFile) tsRootScopedIdentifier(name string, env *scope) bool {
	if f.rootScope == nil || name == "" || env == nil {
		return false
	}
	_, decl, ok := f.lookupBindingScope(env, name)
	return ok && decl == f.rootScope
}

func (f *sourceFile) tsRootCounterIncrement(n *sitter.Node, env *scope) bool {
	left := unwrapExpr(n.ChildByFieldName("left"))
	if kind(left) != "identifier" {
		return false
	}
	name := f.text(left)
	if !f.tsRootScopedIdentifier(name, env) {
		return false
	}
	right := unwrapExpr(n.ChildByFieldName("right"))
	if kind(n) == "augmented_assignment_expression" {
		op := f.text(n.ChildByFieldName("operator"))
		if op == "" {
			op = strings.TrimSpace(f.text(n))
		}
		if strings.Contains(op, "+=") || op == "+=" {
			return true
		}
		if strings.HasPrefix(op, "+=") {
			return true
		}
		// In case operator is represented as a child token on its own.
		return kind(right) == "number" && strings.Contains(f.text(n), "+=")
	}
	if kind(n) != "assignment_expression" || f.text(n.ChildByFieldName("operator")) != "=" {
		return false
	}
	if kind(right) != "binary_expression" || f.text(right.ChildByFieldName("operator")) != "+" {
		return false
	}
	l := unwrapExpr(right.ChildByFieldName("left"))
	r := unwrapExpr(right.ChildByFieldName("right"))
	return (kind(l) == "identifier" && f.text(l) == name && kind(r) == "number") ||
		(kind(r) == "identifier" && f.text(r) == name && kind(l) == "number")
}
