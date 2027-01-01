package python

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

func isPySessionGeneratorCall(name string) bool {
	if name == "mcp.server.streamable_http_manager.StreamableHTTPSessionManager" || isStreamableHTTPTransportName(name) {
		return true
	}
	if isConstructor(name) {
		return true
	}
	return strings.HasSuffix(name, ".streamable_http_app") ||
		strings.HasSuffix(name, ".http_app") ||
		strings.HasSuffix(name, ".run")
}

func (f *sourceFile) inspectPySessionIDGenerator(call *sitter.Node, name string, args *sitter.Node, env *scope) {
	if call == nil || args == nil || !isPySessionGeneratorCall(name) || f.remaining < 0 {
		return
	}
	value := f.keyword(args, "session_id_generator")
	if value == nil {
		return
	}
	if !f.pySessionGeneratorWeak(value, env, 0, make(map[uintptr]bool)) {
		return
	}
	f.transports.Options(call.Id()).WeakSessionIDGenerator = true
}

func (f *sourceFile) inspectPySessionAttributeAssignment(left, right *sitter.Node, env *scope) {
	if left == nil || right == nil || left.Kind() != "attribute" {
		return
	}
	if f.text(left.ChildByFieldName("attribute")) != "session_id_generator" {
		return
	}
	if !f.pySessionGeneratorWeak(right, env, 0, make(map[uintptr]bool)) {
		return
	}
	if obj := left.ChildByFieldName("object"); obj != nil {
		if target := f.transportNode(obj, env); target != 0 {
			f.transports.Options(target).WeakSessionIDGenerator = true
		}
	}
}

func (f *sourceFile) pySessionGeneratorWeak(expr *sitter.Node, env *scope, depth int, seen map[uintptr]bool) bool {
	if expr == nil || depth > 2 || f.remaining < 0 {
		return false
	}
	u := unwrapPyExpr(expr)
	if u == nil {
		return false
	}
	switch u.Kind() {
	case "lambda":
		return f.pyScanSessionGeneratorFunction(u, env, depth, seen)
	case "identifier":
		if fn, ok := f.pyLookupCallback(f.text(u), env); ok {
			return f.pyScanSessionGeneratorFunction(fn, env, depth, seen)
		}
		return false
	case "call":
		// A callback wrapper such as functools.partial is resolved through its
		// local helper arguments while scanning the call node itself.
		return f.pyScanSessionGeneratorNode(u, env, depth, seen, 0)
	}
	return f.pyScanSessionGeneratorNode(u, env, depth, seen, 0)
}

func (f *sourceFile) pyLookupCallback(name string, env *scope) (*sitter.Node, bool) {
	if name == "" {
		return nil, false
	}
	if env != nil {
		b := env.lookup(name)
		if b.fn != nil && b.fn.node != nil {
			return b.fn.node, true
		}
		if b.callback != nil {
			return b.callback, true
		}
	}
	if fn := f.pyFunctionNodes[name]; fn != nil {
		return fn, true
	}
	return nil, false
}

func (f *sourceFile) pyScanSessionGeneratorFunction(fn *sitter.Node, env *scope, depth int, seen map[uintptr]bool) bool {
	if fn == nil || depth > 2 || f.remaining < 0 {
		return false
	}
	if seen[fn.Id()] {
		return false
	}
	seen[fn.Id()] = true
	switch fn.Kind() {
	case "function_definition":
		body := fn.ChildByFieldName("body")
		return f.pyScanSessionGeneratorNode(body, env, depth, seen, 0)
	case "lambda":
		body := fn.ChildByFieldName("body")
		if body == nil {
			for child := range children(fn) {
				body = child
			}
		}
		return f.pyScanSessionGeneratorNode(body, env, depth, seen, 0)
	default:
		return f.pyScanSessionGeneratorNode(fn, env, depth, seen, 0)
	}
}

func (f *sourceFile) pyScanSessionGeneratorNode(n *sitter.Node, env *scope, depth int, seen map[uintptr]bool, steps int) bool {
	if n == nil || depth > 2 || steps > 4096 || f.remaining < 0 {
		return false
	}
	if !f.allowExpansion(1) {
		return false
	}
	steps++
	if n.Kind() == "function_definition" || n.Kind() == "class_definition" || n.Kind() == "lambda" {
		return false
	}
	if n.Kind() == "call" {
		if f.pyWeakSessionCall(n, env) {
			return true
		}
		if depth < 2 {
			if fn := n.ChildByFieldName("function"); fn != nil && fn.Kind() == "identifier" {
				if helper, ok := f.pyLookupCallback(f.text(fn), env); ok && !seen[helper.Id()] {
					if f.pyScanSessionGeneratorFunction(helper, env, depth+1, seen) {
						return true
					}
				}
			}
		}
	}
	if n.Kind() == "augmented_assignment" || n.Kind() == "assignment" {
		if f.pyCounterIncrement(n) {
			return true
		}
	}
	for child := range children(n) {
		if f.pyScanSessionGeneratorNode(child, env, depth, seen, steps) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyWeakSessionCall(n *sitter.Node, env *scope) bool {
	fn := n.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return false
	}
	name := ""
	if env != nil {
		name = env.resolve(f.text(fn))
	}
	raw := strings.TrimSpace(f.text(fn))
	for _, candidate := range []string{name, raw} {
		switch candidate {
		case "random.randint", "random.random", "random.choice", "random.randrange",
			"uuid.uuid1", "time.time":
			return true
		}
	}
	return false
}

func (f *sourceFile) pyCounterIncrement(n *sitter.Node) bool {
	left := n.ChildByFieldName("left")
	if left == nil {
		return false
	}
	switch left.Kind() {
	case "identifier", "attribute":
	default:
		return false
	}
	right := n.ChildByFieldName("right")
	if right == nil {
		return false
	}
	if n.Kind() == "augmented_assignment" {
		if right.Kind() != "integer" && right.Kind() != "float" {
			return false
		}
		op := n.ChildByFieldName("operator")
		if op != nil && f.text(op) == "+=" {
			return true
		}
		return strings.Contains(f.text(n), "+=")
	}
	if right.Kind() != "binary_operator" {
		return false
	}
	op := right.ChildByFieldName("operator")
	if op != nil && f.text(op) != "+" {
		return false
	}
	rl, rr := right.ChildByFieldName("left"), right.ChildByFieldName("right")
	if rl == nil || rr == nil {
		return false
	}
	if (rl.Kind() == "identifier" || rl.Kind() == "attribute") && f.text(rl) == f.text(left) &&
		(rr.Kind() == "integer" || rr.Kind() == "float") {
		return true
	}
	return (rr.Kind() == "identifier" || rr.Kind() == "attribute") && f.text(rr) == f.text(left) &&
		(rl.Kind() == "integer" || rl.Kind() == "float")
}
