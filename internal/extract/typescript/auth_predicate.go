package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// Prove a synchronous helper returns equality of the supplied header and a
// nonempty literal credential. Opaque, async, multi-statement, and conditional
// predicates cannot establish an unconditional authentication guard.
func (f *sourceFile) provenAuthPredicate(call, header *sitter.Node, env *scope) bool {
	helper := f.reference(call.ChildByFieldName("function"), env).handler
	if helper == nil || helper.EndByte()-helper.StartByte() > 4096 || strings.HasPrefix(strings.TrimSpace(f.text(helper)), "async") {
		return false
	}
	body := helper.ChildByFieldName("body")
	if kind(body) == "statement_block" {
		stmt := first(body)
		if childCount(body) != 1 || kind(stmt) != "return_statement" {
			return false
		}
		body = first(stmt)
	}
	body = unwrapExpr(body)
	if kind(body) != "binary_expression" || f.text(body.ChildByFieldName("operator")) != "===" {
		return false
	}
	args := call.ChildByFieldName("arguments")
	if childCount(args) > 8 {
		return false
	}
	names := make(map[string]*sitter.Node)
	headerName := ""
	i := 0
	for param := range children(helper.ChildByFieldName("parameters")) {
		arg := nth(args, i)
		i++
		name := f.paramIdent(param)
		if name == "" || arg == nil || kind(arg) == "spread_element" {
			return false
		}
		names[name] = arg
		if unwrapExpr(arg).Id() == unwrapExpr(header).Id() {
			headerName = name
		}
	}
	if headerName == "" {
		return false
	}
	left, right := unwrapExpr(body.ChildByFieldName("left")), unwrapExpr(body.ChildByFieldName("right"))
	other := right
	if kind(left) != "identifier" || f.text(left) != headerName {
		if kind(right) != "identifier" || f.text(right) != headerName {
			return false
		}
		other = left
	}
	if kind(other) == "identifier" {
		other = names[f.text(other)]
	}
	value := f.literal(f.constantValue(other))
	return value != nil && *value != ""
}
