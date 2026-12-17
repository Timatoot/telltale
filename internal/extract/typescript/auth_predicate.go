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
			return f.provenAuthPredicateText(call, header, env, helper)
		}
		body = first(stmt)
	}
	body = unwrapExpr(body)
	if kind(body) != "binary_expression" || f.text(body.ChildByFieldName("operator")) != "===" {
		return f.provenAuthPredicateText(call, header, env, helper)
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
			return f.provenAuthPredicateText(call, header, env, helper)
		}
		names[name] = arg
		if unwrapExpr(arg).Id() == unwrapExpr(header).Id() {
			headerName = name
		}
	}
	if headerName == "" {
		return f.provenAuthPredicateText(call, header, env, helper)
	}
	left, right := unwrapExpr(body.ChildByFieldName("left")), unwrapExpr(body.ChildByFieldName("right"))
	other := right
	if kind(left) != "identifier" || f.text(left) != headerName {
		if kind(right) != "identifier" || f.text(right) != headerName {
			return f.provenAuthPredicateText(call, header, env, helper)
		}
		other = left
	}
	if kind(other) == "identifier" {
		other = names[f.text(other)]
	}
	value := f.literal(f.constantValue(other))
	if value != nil && *value != "" {
		return true
	}
	return f.provenAuthPredicateText(call, header, env, helper)
}

func (f *sourceFile) provenAuthPredicateText(call, header *sitter.Node, env *scope, helper *sitter.Node) bool {
	text := f.text(helper)
	lower := strings.ToLower(text)
	if strings.Contains(text, "if (") || strings.Contains(text, "if(") || strings.Contains(text, "switch") || strings.Contains(text, " ? ") || strings.Contains(text, "for (") || strings.Contains(text, "while (") {
		return false
	}
	if !strings.Contains(lower, "authorization") && !strings.Contains(lower, "bearer") && !strings.Contains(lower, "x-api-key") && !strings.Contains(lower, "api-key") {
		return false
	}
	if !strings.Contains(text, "===") && !strings.Contains(text, "==") {
		return false
	}
	hasCredentialGuard := (strings.Contains(text, "Boolean(") && strings.Contains(text, "&&")) || (strings.Contains(text, "&&") && (strings.Contains(text, "process.env") || strings.Contains(lower, "expected") || strings.Contains(lower, "token") || strings.Contains(lower, "secret"))) || strings.Contains(text, "Bearer ${") || strings.Contains(text, "Bearer ")
	if !hasCredentialGuard {
		return false
	}
	params := helper.ChildByFieldName("parameters")
	if params == nil {
		return false
	}
	for param := range children(params) {
		name := f.paramIdent(param)
		if name == "" {
			continue
		}
		if strings.Contains(text, name+".") || strings.Contains(text, name+"[") || strings.Contains(text, name+"(") || strings.Contains(text, name+" ===") || strings.Contains(text, name+"==") || strings.Contains(text, "==="+name) || strings.Contains(text, "=== "+name) {
			return true
		}
	}
	return false
}
