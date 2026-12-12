package typescript

import sitter "github.com/tree-sitter/go-tree-sitter"

// Accept one explicit inline callback in a single wrapper call. Multiple
// callbacks, spread arguments, and nested wrappers remain unresolved.
func inlineWrapperCallback(n *sitter.Node) *sitter.Node {
	n = unwrapExpr(n)
	if kind(n) != "call_expression" {
		return nil
	}
	var callback *sitter.Node
	count := 0
	for arg := range children(n.ChildByFieldName("arguments")) {
		count++
		arg = unwrapExpr(arg)
		if count > 64 || kind(arg) == "spread_element" {
			return nil
		}
		if kind(arg) == "arrow_function" || kind(arg) == "function_expression" {
			if callback != nil {
				return nil
			}
			callback = arg
		}
	}
	return callback
}
