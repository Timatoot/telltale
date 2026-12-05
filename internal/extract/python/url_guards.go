package python

import sitter "github.com/tree-sitter/go-tree-sitter"

// Recognize a literal hostname check that rejects before the next statement.
// Only direct forwarding of the checked identifier carries this guard.
func (f *sourceFile) guardedHelperURL(call, arg *sitter.Node, env *scope) bool {
	if arg.Kind() != "identifier" {
		return false
	}
	stmt := call
	for p := call.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "await", "parenthesized_expression", "return_statement", "expression_statement":
			stmt = p
		case "block":
			return f.rejectsOtherHosts(stmt.PrevNamedSibling(), arg, env)
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) rejectsOtherHosts(guard, arg *sitter.Node, env *scope) bool {
	if guard == nil || guard.Kind() != "if_statement" || guard.ChildByFieldName("alternative") != nil {
		return false
	}
	reject := firstChild(guard.ChildByFieldName("consequence"))
	test := guard.ChildByFieldName("condition")
	if reject == nil || (reject.Kind() != "raise_statement" && reject.Kind() != "return_statement") ||
		test == nil || test.Kind() != "comparison_operator" {
		return false
	}
	host, allowed := firstChild(test), nthChild(test, 1)
	if host == nil || host.Kind() != "attribute" || f.text(host.ChildByFieldName("attribute")) != "hostname" ||
		allowed == nil || nthChild(test, 2) != nil {
		return false
	}
	parse := host.ChildByFieldName("object")
	if parse == nil || parse.Kind() != "call" {
		return false
	}
	fn := parse.ChildByFieldName("function")
	if fn.EndByte()-fn.StartByte() > 1024 {
		return false
	}
	name := env.resolve(f.text(fn))
	args := parse.ChildByFieldName("arguments")
	value := firstChild(args)
	if (name != "urllib.parse.urlparse" && name != "urllib.parse.urlsplit") ||
		value == nil || value.Kind() != "identifier" || f.text(value) != f.text(arg) || nthChild(args, 1) != nil {
		return false
	}
	op := test.ChildByFieldName("operators")
	if op == nil || !f.allowExpansion(int(allowed.EndByte()-allowed.StartByte())) {
		return false
	}
	switch op.Kind() {
	case "!=":
		return f.literalHostname(allowed)
	case "not in":
		switch allowed.Kind() {
		case "list", "tuple", "set":
			for host := range children(allowed) {
				if !f.literalHostname(host) {
					return false
				}
			}
			return firstChild(allowed) != nil
		}
	}
	return false
}

func (f *sourceFile) literalHostname(node *sitter.Node) bool {
	host := f.literal(node)
	if host == nil || *host == "" {
		return false
	}
	for _, r := range *host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == ':':
		default:
			return false
		}
	}
	return true
}
