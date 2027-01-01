package python

import (
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	ruleSamplingContextOvershare  = "SAMPLING-CONTEXT-OVERSHARE"
	ruleSamplingContextThisServer = "SAMPLING-CONTEXT-THISSERVER"
	ruleSamplingUnboundedLoop     = "SAMPLING-UNBOUNDED-TOOL-LOOP"
)

func (f *sourceFile) recordSamplingIssue(ruleID, trigger string, locNode *sitter.Node, surfaceID, detail, excerpt string) {
	if locNode == nil || !f.allowExpansion(128+len(detail)+len(excerpt)) {
		return
	}
	loc := *f.location(locNode)
	for _, existing := range f.samplingIssues {
		if existing.RuleID == ruleID && existing.Trigger == trigger && existing.Location == loc {
			return
		}
	}
	f.samplingIssues = append(f.samplingIssues, model.SamplingIssue{
		Lang:      model.LangPython,
		RuleID:    ruleID,
		Trigger:   trigger,
		Location:  loc,
		SurfaceID: surfaceID,
		Detail:    detail,
		Excerpt:   excerpt,
	})
}

func (f *sourceFile) inspectPySamplingCall(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "call" {
		return
	}
	args := n.ChildByFieldName("arguments")
	if f.isPySamplingCallee(n.ChildByFieldName("function"), env) {
		val := f.keyword(args, "include_context")
		if val == nil {
			val = f.keyword(args, "includeContext")
		}
		if val == nil {
			val = f.pySamplingDictField(args, "include_context", "includeContext")
		}
		if val != nil {
			if lit := f.metadataLiteral(val, env); lit != nil {
				switch *lit {
				case "allServers":
					f.recordSamplingIssue(ruleSamplingContextOvershare, "sampling_context_all_servers", n, "",
						"Sampling call shares context with all servers via include_context.", `include_context="allServers"`)
				case "thisServer":
					if !f.pyHasNearbyApprovalGuard(n) {
						f.recordSamplingIssue(ruleSamplingContextThisServer, "sampling_context_this_server", n, "",
							"Sampling call shares this server's context without a nearby approval guard.", `include_context="thisServer"`)
					}
				}
			}
		}
	}
	f.inspectPyToolConcurrency(n, env)
}

func (f *sourceFile) isPySamplingCallee(fn *sitter.Node, env *scope) bool {
	fn = unwrapPyExpr(fn)
	if fn == nil {
		return false
	}
	switch fn.Kind() {
	case "attribute":
		attr := f.text(fn.ChildByFieldName("attribute"))
		switch attr {
		case "create_message", "createMessage":
			return f.pySamplingReceiverIsMCP(fn.ChildByFieldName("object"), true)
		case "sample":
			return f.pySamplingReceiverIsMCP(fn.ChildByFieldName("object"), false)
		}
	case "identifier":
		name := f.text(fn)
		if env != nil {
			if resolved := env.resolve(name); resolved != "" {
				name = resolved
			}
		}
		last := name[strings.LastIndexByte(name, '.')+1:]
		return last == "create_message" || last == "createMessage"
	}
	return false
}

func (f *sourceFile) pySamplingReceiverIsMCP(obj *sitter.Node, allowSession bool) bool {
	obj = unwrapPyExpr(obj)
	if obj == nil {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(f.text(obj)))
	if name == "" {
		return false
	}
	for _, marker := range []string{"ctx", "context", "sampling"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	if allowSession {
		for _, marker := range []string{"session", "client", "mcp", "server"} {
			if strings.Contains(name, marker) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pySamplingDictField(args *sitter.Node, keys ...string) *sitter.Node {
	dict := unwrapPyExpr(firstChild(args))
	if dict == nil || dict.Kind() != "dictionary" {
		return nil
	}
	for pair := range children(dict) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.literal(pair.ChildByFieldName("key"))
		if key == nil {
			continue
		}
		for _, wanted := range keys {
			if *key == wanted {
				return pair.ChildByFieldName("value")
			}
		}
	}
	return nil
}

func (f *sourceFile) pyHasNearbyApprovalGuard(n *sitter.Node) bool {
	fn := pyEnclosingFunction(n)
	if fn == nil {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil || body.StartByte() >= n.StartByte() {
		return false
	}
	limit := int(n.StartByte())
	found := false
	f.pyWalkLoopBody(body, func(node *sitter.Node) bool {
		if int(node.StartByte()) >= limit {
			return false
		}
		switch node.Kind() {
		case "if_statement", "elif_clause", "while_statement":
			if cond := node.ChildByFieldName("condition"); cond != nil && f.pyApprovalGuardExpr(cond, limit) {
				found = true
				return true
			}
		case "assert_statement":
			if cond := firstChild(node); cond != nil && f.pyApprovalGuardExpr(cond, limit) {
				found = true
				return true
			}
		case "conditional_expression":
			cond := node.ChildByFieldName("condition")
			if cond == nil {
				cond = nthChild(node, 1)
			}
			if cond != nil && f.pyApprovalGuardExpr(cond, limit) {
				found = true
				return true
			}
		case "call":
			if f.pyApprovalCallExpr(node, limit) {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) pyApprovalGuardExpr(expr *sitter.Node, limit int) bool {
	if expr == nil || int(expr.StartByte()) >= limit {
		return false
	}
	found := false
	steps := 0
	var walk func(n *sitter.Node, depth int)
	walk = func(n *sitter.Node, depth int) {
		if n == nil || found || depth > 64 || steps > 2048 || int(n.StartByte()) >= limit {
			return
		}
		steps++
		switch n.Kind() {
		case "string", "concatenated_string", "comment", "integer", "float", "true", "false", "none":
			return
		case "identifier":
			if pyApprovalName(f.text(n)) {
				found = true
			}
			return
		case "attribute":
			if pyApprovalName(f.text(n.ChildByFieldName("attribute"))) {
				found = true
				return
			}
		case "call":
			if f.pyApprovalCallExpr(n, limit) {
				found = true
				return
			}
		}
		for child := range children(n) {
			walk(child, depth+1)
		}
	}
	walk(expr, 0)
	return found
}

func (f *sourceFile) pyApprovalCallExpr(call *sitter.Node, limit int) bool {
	if call == nil || call.Kind() != "call" || int(call.StartByte()) >= limit {
		return false
	}
	fn := unwrapPyExpr(call.ChildByFieldName("function"))
	if fn == nil {
		return false
	}
	name := ""
	switch fn.Kind() {
	case "identifier":
		name = f.text(fn)
	case "attribute":
		name = f.text(fn.ChildByFieldName("attribute"))
	}
	return pyApprovalName(name)
}

func pyApprovalName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, marker := range []string{"approv", "consent", "confirm", "elicit", "permission"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (f *sourceFile) inspectPyToolConcurrency(n *sitter.Node, env *scope) {
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	val := f.keyword(args, "tool_concurrency")
	if val == nil || !f.pyZeroLiteral(val) {
		return
	}
	fn := n.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return
	}
	raw := strings.TrimSpace(f.text(fn))
	resolved := raw
	if env != nil {
		if r := env.resolve(f.text(fn)); r != "" {
			resolved = r
		}
	}
	last := resolved[strings.LastIndexByte(resolved, '.')+1:]
	if !isConstructor(resolved) && !isConstructor(raw) && last != "FastMCP" && last != "MCPServer" && last != "Settings" {
		return
	}
	f.recordSamplingIssue(ruleSamplingUnboundedLoop, "fastmcp_tool_concurrency_zero", n, "",
		"FastMCP tool_concurrency is set to 0, removing the bound on concurrent tool execution.", "tool_concurrency=0")
}

func (f *sourceFile) inspectPySamplingAssignment(n, left, right *sitter.Node, env *scope) {
	if n == nil || left == nil || right == nil || !f.pyZeroLiteral(right) {
		return
	}
	left = unwrapPyExpr(left)
	if left == nil {
		return
	}
	key := ""
	var receiver *sitter.Node
	switch left.Kind() {
	case "attribute":
		key = f.text(left.ChildByFieldName("attribute"))
		receiver = left.ChildByFieldName("object")
	case "subscript":
		if lit := f.metadataLiteral(left.ChildByFieldName("subscript"), env); lit != nil {
			key = *lit
		}
		receiver = left.ChildByFieldName("value")
	}
	if key != "tool_concurrency" || !f.pyToolConcurrencyReceiverAllowed(receiver, env) {
		return
	}
	f.recordSamplingIssue(ruleSamplingUnboundedLoop, "fastmcp_tool_concurrency_zero", n, "",
		"FastMCP tool_concurrency is set to 0, removing the bound on concurrent tool execution.", "tool_concurrency=0")
}

func (f *sourceFile) pyToolConcurrencyReceiverAllowed(receiver *sitter.Node, env *scope) bool {
	receiver = unwrapPyExpr(receiver)
	if receiver == nil {
		return false
	}
	text := strings.ToLower(strings.TrimSpace(f.text(receiver)))
	for _, marker := range []string{"settings", "fastmcp", "mcpserver"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	root := receiver
	for depth := 0; root != nil && depth < 16; depth++ {
		switch root.Kind() {
		case "attribute":
			root = root.ChildByFieldName("object")
		case "subscript":
			root = root.ChildByFieldName("value")
		case "identifier":
			if env != nil {
				b := env.lookup(f.text(root))
				if b.serverKind() != unknownServer {
					return true
				}
				qualified := strings.ToLower(b.qualified)
				if strings.Contains(qualified, "fastmcp") || strings.Contains(qualified, "mcpserver") || strings.Contains(qualified, ".settings") {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) pyZeroLiteral(n *sitter.Node) bool {
	n = unwrapPyExpr(n)
	if n == nil || n.Kind() != "integer" {
		return false
	}
	raw := strings.ReplaceAll(strings.TrimSpace(f.text(n)), "_", "")
	if raw == "" {
		return false
	}
	v, err := strconv.ParseInt(raw, 0, 64)
	return err == nil && v == 0
}

func (f *sourceFile) inspectPySamplingLoop(loop *sitter.Node, env *scope) {
	if loop == nil || loop.Kind() != "while_statement" {
		return
	}
	body := loop.ChildByFieldName("body")
	if body == nil || !f.pyBodyHasSamplingCall(body, env) {
		return
	}
	if f.pyWhileLoopBounded(loop, body) {
		return
	}
	f.recordSamplingIssue(ruleSamplingUnboundedLoop, "unbounded_sampling_loop", loop, "",
		"Unbounded while loop invokes an MCP sampling API without a bounded counter or exit check.", "while")
}

func (f *sourceFile) pyBodyHasSamplingCall(body *sitter.Node, env *scope) bool {
	found := false
	f.pyWalkLoopBody(body, func(n *sitter.Node) bool {
		if n.Kind() == "call" && f.isPySamplingCallee(n.ChildByFieldName("function"), env) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) pyWalkLoopBody(root *sitter.Node, visit func(*sitter.Node) bool) {
	if root == nil {
		return
	}
	steps := 0
	var walk func(n *sitter.Node, depth int, isRoot bool) bool
	walk = func(n *sitter.Node, depth int, isRoot bool) bool {
		if n == nil || depth > 64 || steps > 4096 {
			return true
		}
		steps++
		if !isRoot {
			switch n.Kind() {
			case "function_definition", "class_definition", "lambda":
				return false
			}
		}
		if visit(n) {
			return true
		}
		for child := range children(n) {
			if walk(child, depth+1, false) {
				return true
			}
		}
		return false
	}
	walk(root, 0, true)
}

func (f *sourceFile) pyWhileLoopBounded(loop, body *sitter.Node) bool {
	if f.pyComparisonHasBound(loop.ChildByFieldName("condition")) {
		return true
	}
	boundedExit := false
	f.pyWalkLoopBody(body, func(n *sitter.Node) bool {
		if n.Kind() != "if_statement" {
			return false
		}
		if !f.pyComparisonHasBound(n.ChildByFieldName("condition")) {
			return false
		}
		if f.pyIfExits(n) {
			boundedExit = true
			return true
		}
		return false
	})
	return boundedExit
}

func (f *sourceFile) pyComparisonHasBound(n *sitter.Node) bool {
	n = unwrapPyExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "boolean_operator":
		return f.pyComparisonHasBound(n.ChildByFieldName("left")) || f.pyComparisonHasBound(n.ChildByFieldName("right"))
	case "parenthesized_expression":
		return f.pyComparisonHasBound(firstChild(n))
	case "comparison_operator":
		raw := f.text(n)
		if strings.Contains(raw, "!=") && !strings.Contains(raw, "<") && !strings.Contains(raw, ">") && !strings.Contains(raw, "==") {
			return false
		}
		return strings.ContainsAny(raw, "<>") || strings.Contains(raw, "==")
	}
	return false
}

func (f *sourceFile) pyIfExits(ifStmt *sitter.Node) bool {
	found := false
	f.pyWalkLoopBody(ifStmt, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "break_statement", "return_statement", "raise_statement":
			found = true
			return true
		}
		return false
	})
	return found
}
