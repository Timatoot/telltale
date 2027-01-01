package typescript

import (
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
	if locNode == nil {
		return
	}
	f.remaining -= 128 + len(detail) + len(excerpt)
	if f.remaining < 0 {
		return
	}
	loc := *f.location(locNode)
	for _, existing := range f.result.SamplingIssues {
		if existing.RuleID == ruleID && existing.Trigger == trigger && existing.Location == loc {
			return
		}
	}
	f.result.SamplingIssues = append(f.result.SamplingIssues, model.SamplingIssue{
		Lang:      f.lang,
		RuleID:    ruleID,
		Trigger:   trigger,
		Location:  loc,
		SurfaceID: surfaceID,
		Detail:    detail,
		Excerpt:   excerpt,
	})
}

func (f *sourceFile) inspectTSSamplingCall(n *sitter.Node, env *scope) {
	if n == nil || n.Kind() != "call_expression" {
		return
	}
	if !f.isTSSamplingCallee(n.ChildByFieldName("function"), env) {
		return
	}
	arg := first(n.ChildByFieldName("arguments"))
	if arg == nil {
		return
	}
	arg = f.tsSamplingConst(arg, env)
	if arg == nil {
		return
	}
	obj := f.object(arg)
	val := obj.values["includeContext"]
	if val == nil {
		val = obj.values["include_context"]
	}
	if val == nil {
		return
	}
	lit := f.literal(f.tsSamplingConst(val, env))
	if lit == nil {
		return
	}
	switch *lit {
	case "allServers":
		f.recordSamplingIssue(ruleSamplingContextOvershare, "sampling_context_all_servers", n, "",
			"Sampling call shares context with all servers via includeContext.", `includeContext="allServers"`)
	case "thisServer":
		if !f.tsHasNearbyApprovalGuard(n) {
			f.recordSamplingIssue(ruleSamplingContextThisServer, "sampling_context_this_server", n, "",
				"Sampling call shares this server's context without a nearby approval guard.", `includeContext="thisServer"`)
		}
	}
}

func (f *sourceFile) tsSamplingConst(expr *sitter.Node, env *scope) *sitter.Node {
	if expr == nil {
		return nil
	}
	u := unwrapExpr(f.constantValue(expr))
	if u == nil || kind(u) == "identifier" || kind(u) == "shorthand_property_identifier" {
		orig := unwrapExpr(expr)
		if kind(orig) == "identifier" && env != nil {
			if b, ok := env.lookup(f.text(orig)); ok && b.constant != nil {
				return unwrapExpr(b.constant)
			}
		}
	}
	return u
}

func (f *sourceFile) isTSSamplingCallee(fn *sitter.Node, env *scope) bool {
	fn = unwrapExpr(fn)
	if fn == nil {
		return false
	}
	switch fn.Kind() {
	case "member_expression":
		prop := f.text(fn.ChildByFieldName("property"))
		switch prop {
		case "createMessage", "create_message":
			return f.tsSamplingReceiverIsMCP(fn.ChildByFieldName("object"), true)
		case "sample":
			return f.tsSamplingReceiverIsMCP(fn.ChildByFieldName("object"), false)
		}
	case "identifier":
		name := f.text(fn)
		if env != nil {
			if b := f.reference(fn, env); b.qualified != "" {
				name = b.qualified
			}
		}
		last := name[strings.LastIndexByte(name, '.')+1:]
		return last == "createMessage" || last == "create_message"
	}
	return false
}

func (f *sourceFile) tsSamplingReceiverIsMCP(obj *sitter.Node, allowSession bool) bool {
	obj = unwrapExpr(obj)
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

func (f *sourceFile) tsHasNearbyApprovalGuard(n *sitter.Node) bool {
	fn := tsEnclosingFunction(n)
	if fn == nil {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil || body.StartByte() >= n.StartByte() {
		return false
	}
	limit := int(n.StartByte())
	found := false
	f.tsWalkLoopBody(body, func(node *sitter.Node) bool {
		if int(node.StartByte()) >= limit {
			return false
		}
		switch node.Kind() {
		case "if_statement", "while_statement":
			if cond := node.ChildByFieldName("condition"); cond != nil && f.tsApprovalGuardExpr(cond, limit) {
				found = true
				return true
			}
		case "ternary_expression":
			if cond := node.ChildByFieldName("condition"); cond != nil && f.tsApprovalGuardExpr(cond, limit) {
				found = true
				return true
			}
		case "call_expression":
			if f.tsApprovalCallExpr(node, limit) {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsApprovalGuardExpr(expr *sitter.Node, limit int) bool {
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
		case "string", "template_string", "regex", "number", "true", "false", "null", "undefined", "comment":
			return
		case "identifier", "property_identifier", "shorthand_property_identifier":
			if tsApprovalName(f.text(n)) {
				found = true
			}
			return
		case "call_expression":
			if f.tsApprovalCallExpr(n, limit) {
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

func (f *sourceFile) tsApprovalCallExpr(call *sitter.Node, limit int) bool {
	if call == nil || call.Kind() != "call_expression" || int(call.StartByte()) >= limit {
		return false
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	if fn == nil {
		return false
	}
	name := ""
	switch kind(fn) {
	case "identifier":
		name = f.text(fn)
	case "member_expression":
		name = f.text(fn.ChildByFieldName("property"))
	}
	return tsApprovalName(name)
}

func tsApprovalName(name string) bool {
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

func (f *sourceFile) inspectTSSamplingLoop(loop *sitter.Node, env *scope) {
	if loop == nil {
		return
	}
	switch loop.Kind() {
	case "while_statement", "for_statement":
	default:
		return
	}
	body := loop.ChildByFieldName("body")
	if body == nil || !f.tsBodyHasSamplingCall(body, env) {
		return
	}
	if f.tsLoopBounded(loop, body) {
		return
	}
	keyword := "while"
	if loop.Kind() == "for_statement" {
		keyword = "for"
	}
	f.recordSamplingIssue(ruleSamplingUnboundedLoop, "unbounded_sampling_loop", loop, "",
		"Unbounded loop invokes an MCP sampling API without a bounded counter or exit check.", keyword)
}

func (f *sourceFile) tsBodyHasSamplingCall(body *sitter.Node, env *scope) bool {
	found := false
	f.tsWalkLoopBody(body, func(n *sitter.Node) bool {
		if n.Kind() == "call_expression" && f.isTSSamplingCallee(n.ChildByFieldName("function"), env) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) tsWalkLoopBody(root *sitter.Node, visit func(*sitter.Node) bool) {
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
		if !isRoot && isFunction(n) {
			return false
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

func (f *sourceFile) tsLoopBounded(loop, body *sitter.Node) bool {
	cond := loop.ChildByFieldName("condition")
	if cond != nil && f.tsConditionHasBound(cond) {
		return true
	}
	boundedExit := false
	f.tsWalkLoopBody(body, func(n *sitter.Node) bool {
		if n.Kind() != "if_statement" {
			return false
		}
		if !f.tsConditionHasBound(n.ChildByFieldName("condition")) {
			return false
		}
		if f.tsIfExits(n) {
			boundedExit = true
			return true
		}
		return false
	})
	return boundedExit
}

func (f *sourceFile) tsConditionHasBound(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		switch op {
		case "<", "<=", ">", ">=", "==":
			return true
		case "&&", "||":
			return f.tsConditionHasBound(n.ChildByFieldName("left")) || f.tsConditionHasBound(n.ChildByFieldName("right"))
		}
	case "parenthesized_expression":
		return f.tsConditionHasBound(first(n))
	}
	return false
}

func (f *sourceFile) tsIfExits(ifStmt *sitter.Node) bool {
	found := false
	f.tsWalkLoopBody(ifStmt, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "break_statement", "return_statement", "throw_statement":
			found = true
			return true
		}
		return false
	})
	return found
}
