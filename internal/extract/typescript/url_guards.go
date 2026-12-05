package typescript

import sitter "github.com/tree-sitter/go-tree-sitter"

type urlGuard struct {
	name              string
	allowlist, parsed *sitter.Node
}

func precedingStatement(n *sitter.Node) *sitter.Node {
	for prev, steps := n.PrevNamedSibling(), 0; prev != nil && steps < 8; prev, steps = prev.PrevNamedSibling(), steps+1 {
		if !prev.IsExtra() {
			return prev
		}
	}
	return nil
}

// A rejecting sibling must dominate the call. Follow only wrappers that
// evaluate the call directly, and never a surrounding expression or branch.
func (f *sourceFile) helperURLGuard(call *sitter.Node, env *scope) urlGuard {
	stmt := call
	for depth := 0; depth < 8; depth++ {
		parent := stmt.Parent()
		switch kind(parent) {
		case "await_expression", "parenthesized_expression", "return_statement", "expression_statement":
			stmt = parent
		case "statement_block":
			return f.rejectingURLGuard(precedingStatement(stmt), env)
		default:
			return urlGuard{}
		}
	}
	return urlGuard{}
}

func (f *sourceFile) rejectingURLGuard(guard *sitter.Node, env *scope) urlGuard {
	if kind(guard) != "if_statement" || guard.ChildByFieldName("alternative") != nil {
		return urlGuard{}
	}
	reject := guard.ChildByFieldName("consequence")
	if kind(reject) == "statement_block" {
		reject = first(reject)
	}
	if kind(reject) != "return_statement" && kind(reject) != "throw_statement" {
		return urlGuard{}
	}
	test := unwrapExpr(guard.ChildByFieldName("condition"))
	switch kind(test) {
	case "binary_expression":
		if kind(test.ChildByFieldName("operator")) == "!==" {
			left, right := test.ChildByFieldName("left"), test.ChildByFieldName("right")
			if f.literalHostname(right) {
				return f.hostnameGuard(left, guard, env)
			}
			if f.literalHostname(left) {
				return f.hostnameGuard(right, guard, env)
			}
		}
	case "unary_expression":
		if kind(test.ChildByFieldName("operator")) != "!" {
			break
		}
		call := unwrapExpr(test.ChildByFieldName("argument"))
		if kind(call) != "call_expression" || call.ChildByFieldName("optional_chain") != nil {
			break
		}
		fn := call.ChildByFieldName("function")
		if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "includes" &&
			fn.ChildByFieldName("optional_chain") == nil {
			out := f.hostnameGuard(onlyArgument(call.ChildByFieldName("arguments")), guard, env)
			out.allowlist = fn.ChildByFieldName("object")
			return out
		}
	}
	return urlGuard{}
}

func (f *sourceFile) hostnameGuard(host, guard *sitter.Node, env *scope) urlGuard {
	host = unwrapExpr(host)
	if kind(host) != "member_expression" || f.text(host.ChildByFieldName("property")) != "hostname" ||
		host.ChildByFieldName("optional_chain") != nil {
		return urlGuard{}
	}
	parsed := unwrapExpr(host.ChildByFieldName("object"))
	build := parsed
	if kind(parsed) == "identifier" {
		// The const parse must directly precede the guard so the checked URL
		// and the forwarded value cannot diverge between statements.
		prev := precedingStatement(guard)
		decl := first(prev)
		if kind(prev) != "lexical_declaration" || kind(decl) != "variable_declarator" || nth(prev, 1) != nil {
			return urlGuard{}
		}
		build = f.constantValue(parsed)
		value := unwrapExpr(decl.ChildByFieldName("value"))
		if build == nil || value == nil || build.Id() != value.Id() {
			return urlGuard{}
		}
	}
	if kind(build) != "new_expression" {
		return urlGuard{}
	}
	ctor := unwrapExpr(build.ChildByFieldName("constructor"))
	if kind(ctor) != "identifier" || f.text(ctor) != "URL" {
		return urlGuard{}
	}
	if b, shadowed := env.lookup("URL"); shadowed && b.qualified != "node:url.URL" && b.qualified != "url.URL" {
		return urlGuard{}
	}
	arg := unwrapExpr(onlyArgument(build.ChildByFieldName("arguments")))
	if kind(arg) != "identifier" {
		return urlGuard{}
	}
	return urlGuard{name: f.text(arg), parsed: parsed}
}

func (g urlGuard) matches(f *sourceFile, arg *sitter.Node) bool {
	if g.name == "" {
		return false
	}
	arg = unwrapExpr(arg)
	return (kind(arg) == "identifier" || kind(arg) == "shorthand_property_identifier") && f.text(arg) == g.name
}

func (g urlGuard) proven(f *sourceFile) bool {
	if kind(f.constantValue(g.parsed)) != "new_expression" {
		return false
	}
	if g.allowlist == nil {
		return true
	}
	list := f.constantValue(g.allowlist)
	if kind(list) != "array" || list.EndByte()-list.StartByte() > 4096 || first(list) == nil {
		return false
	}
	for host := range children(list) {
		if !f.literalHostname(host) {
			return false
		}
	}
	return true
}

func (f *sourceFile) literalHostname(n *sitter.Node) bool {
	if n == nil || n.EndByte()-n.StartByte() > 1024 {
		return false
	}
	value := f.literal(n)
	if value == nil || *value == "" {
		return false
	}
	for _, r := range *value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
		default:
			return false
		}
	}
	return true
}
