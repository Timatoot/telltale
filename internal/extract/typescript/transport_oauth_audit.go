package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	ruleOAuthMissingAudience = "TRANSPORT-OAUTH-MISSING-AUDIENCE"
	ruleOAuthQueryToken      = "TRANSPORT-OAUTH-QUERY-TOKEN"     //nolint:gosec // Static finding rule ID, not a credential.
	ruleAuthFailOpenSecret   = "TRANSPORT-AUTH-FAIL-OPEN-SECRET" //nolint:gosec // Static finding rule ID, not a credential.
)

func (f *sourceFile) recordTransportAuthIssue(ruleID, trigger string, locNode *sitter.Node, detail, excerpt string) {
	if locNode == nil {
		return
	}
	f.recordTransportAuthIssueAt(ruleID, trigger, *f.location(locNode), detail, excerpt)
}

func (f *sourceFile) recordTransportAuthIssueAt(ruleID, trigger string, loc model.Location, detail, excerpt string) {
	f.remaining -= 128 + len(detail) + len(excerpt)
	if f.remaining < 0 {
		return
	}
	for _, existing := range f.result.TransportAuthIssues {
		if existing.RuleID == ruleID && existing.Trigger == trigger && existing.Location == loc {
			return
		}
	}
	f.result.TransportAuthIssues = append(f.result.TransportAuthIssues, model.OAuthIssue{
		Lang:               f.lang,
		RuleID:             ruleID,
		Trigger:            trigger,
		Location:           loc,
		Detail:             detail,
		Excerpt:            excerpt,
		RequiresOAuthScope: false,
	})
}

func (f *sourceFile) tsSubtree(root *sitter.Node, visit func(*sitter.Node) bool) {
	if root == nil {
		return
	}
	count := 0
	var walk func(*sitter.Node, int) bool
	walk = func(n *sitter.Node, depth int) bool {
		if n == nil || depth > 64 {
			return false
		}
		count++
		if count > 4096 {
			return false
		}
		if visit(n) {
			return true
		}
		for child := range children(n) {
			if walk(child, depth+1) {
				return true
			}
		}
		return false
	}
	walk(root, 0)
}

func (f *sourceFile) tsConstNode(n *sitter.Node, env *scope) *sitter.Node {
	for depth := 0; n != nil && depth < maxConstDepth; depth++ {
		n = unwrapExpr(n)
		if n == nil || kind(n) != "identifier" || env == nil {
			return n
		}
		b, ok := env.lookup(f.text(n))
		if !ok || b.constant == nil {
			return n
		}
		n = b.constant
	}
	return n
}

func (f *sourceFile) tsLiteralString(n *sitter.Node, env *scope) *string {
	if n == nil {
		return nil
	}
	resolved := f.tsConstNode(n, env)
	if resolved == nil {
		return nil
	}
	return f.literal(unwrapExpr(resolved))
}

func (f *sourceFile) tsIsEmptyStringLiteral(n *sitter.Node, env *scope) bool {
	lit := f.tsLiteralString(n, env)
	return lit != nil && *lit == ""
}

func (f *sourceFile) tsIsProcessEnvRead(n *sitter.Node) bool {
	return f.isProcessEnvExpr(n)
}

func isTSAuthSecretEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, nonSecretSuffix := range []string{
		"_URL", "_URI", "_ENDPOINT", "_HOST", "_PORT", "_DIR", "_PATH", "_ROOT", "_FILE",
		"_ENABLED", "_DISABLED", "_FLAG", "_TIMEOUT", "_TTL", "_HEADER", "_NAME",
		"_ISSUER", "_AUDIENCE", "_SCOPE", "_SCOPES", "_MODE", "_TYPE", "_FORMAT",
		"_REGION", "_BUCKET", "_PIPE", "_ENV", "_IGNORE",
	} {
		if strings.HasSuffix(upper, nonSecretSuffix) {
			return false
		}
	}
	segments := strings.FieldsFunc(upper, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for _, seg := range segments {
		switch seg {
		case "TOKEN", "SECRET", "APIKEY", "PASSWORD", "PASSWD", "BEARER",
			"JWT", "HMAC", "SIGNING", "CREDENTIAL", "CREDENTIALS", "PASSPHRASE", "KEY", "AUTH":
			return true
		}
	}
	return false
}

func (f *sourceFile) tsProcessEnvAuthSecretKey(n *sitter.Node, env *scope) bool {
	n = unwrapExpr(n)
	if n == nil || !f.tsIsProcessEnvRead(n) {
		return false
	}
	switch kind(n) {
	case "member_expression":
		return isTSAuthSecretEnvKey(f.text(n.ChildByFieldName("property")))
	case "subscript_expression":
		if lit := f.tsLiteralString(n.ChildByFieldName("index"), env); lit != nil {
			return isTSAuthSecretEnvKey(*lit)
		}
	}
	return false
}

// tsEmptyEnvSecret reports whether an expression is an auth-secret-shaped
// process.env read whose missing-value fallback is an empty string.
func (f *sourceFile) tsEmptyEnvSecret(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 12 || env == nil {
		return false
	}
	n = unwrapExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "identifier":
		b, ok := env.lookup(f.text(n))
		return ok && b.emptyEnvSecret
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op != "??" && op != "||" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if f.tsProcessEnvAuthSecretKey(left, env) && f.tsIsEmptyStringLiteral(right, env) {
			return true
		}
		return (f.tsEmptyEnvSecret(left, env, depth+1) || f.tsProcessEnvAuthSecretKey(left, env)) && f.tsIsEmptyStringLiteral(right, env)
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "identifier" && f.text(fn) == "String" {
			return f.tsEmptyEnvSecret(first(n.ChildByFieldName("arguments")), env, depth+1)
		}
		if kind(fn) == "member_expression" {
			switch f.text(fn.ChildByFieldName("property")) {
			case "trim", "trimStart", "trimEnd", "toString":
				return f.tsEmptyEnvSecret(fn.ChildByFieldName("object"), env, depth+1)
			}
		}
	}
	return false
}

func (f *sourceFile) tsSameSecretExpr(a, b *sitter.Node) bool {
	a, b = unwrapExpr(a), unwrapExpr(b)
	if a == nil || b == nil {
		return false
	}
	return strings.TrimSpace(f.text(a)) == strings.TrimSpace(f.text(b))
}

func (f *sourceFile) tsConditionGuardsEmptySecret(cond, weak *sitter.Node, env *scope) bool {
	cond = unwrapExpr(cond)
	if cond == nil || weak == nil {
		return false
	}
	switch kind(cond) {
	case "unary_expression":
		if f.text(cond.ChildByFieldName("operator")) != "!" {
			return false
		}
		arg := unwrapExpr(cond.ChildByFieldName("argument"))
		if f.tsSameSecretExpr(arg, weak) {
			return true
		}
		return f.tsEmptyEnvSecret(arg, env, 0) && f.tsSameSecretExpr(arg, weak)
	case "binary_expression":
		op := f.text(cond.ChildByFieldName("operator"))
		left, right := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		switch op {
		case "===", "==", "!==", "!=":
			if f.tsSameSecretExpr(left, weak) && f.tsIsAbsentValue(right) {
				return op == "===" || op == "=="
			}
			if f.tsSameSecretExpr(right, weak) && f.tsIsAbsentValue(left) {
				return op == "===" || op == "=="
			}
		case "||":
			return f.tsConditionGuardsEmptySecret(left, weak, env) ||
				f.tsConditionGuardsEmptySecret(right, weak, env)
		}
	}
	return false
}

func (f *sourceFile) tsBlockRejectsEmptySecret(block *sitter.Node, owner *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	if f.rejectsAuthentication(block, owner, env) || f.rejectsEmptySecret(block, owner, env) {
		return true
	}
	rejects := false
	f.tsSubtree(block, func(n *sitter.Node) bool {
		if kind(n) != "return_statement" {
			return false
		}
		expr := unwrapExpr(first(n))
		if expr != nil && kind(expr) == "false" {
			rejects = true
			return true
		}
		return false
	})
	return rejects
}

func (f *sourceFile) tsEnclosingIfCondition(anchor *sitter.Node) (*sitter.Node, *sitter.Node) {
	if anchor == nil {
		return nil, nil
	}
	start, end := anchor.StartByte(), anchor.EndByte()
	for p := anchor.Parent(); p != nil; p = p.Parent() {
		switch kind(p) {
		case "if_statement":
			cond := p.ChildByFieldName("condition")
			if cond != nil && start >= cond.StartByte() && end <= cond.EndByte() {
				return cond, p.ChildByFieldName("consequence")
			}
			return nil, nil
		case "function_declaration", "function_expression", "arrow_function", "method_definition":
			return nil, nil
		}
	}
	return nil, nil
}

func (f *sourceFile) tsWeakSecretCandidates(weak *sitter.Node, env *scope) []*sitter.Node {
	if weak == nil {
		return nil
	}
	candidates := []*sitter.Node{weak}
	appendWeak := func(root *sitter.Node) {
		if root == nil {
			return
		}
		f.tsSubtree(root, func(cur *sitter.Node) bool {
			if kind(cur) == "identifier" && cur.Id() != weak.Id() {
				if b, ok := env.lookup(f.text(cur)); ok && b.emptyEnvSecret {
					for _, existing := range candidates {
						if existing.Id() == cur.Id() {
							return false
						}
					}
					candidates = append(candidates, cur)
				}
			}
			return false
		})
	}
	appendWeak(weak)
	if kind(weak) == "identifier" {
		if b, ok := env.lookup(f.text(weak)); ok {
			appendWeak(b.emptyEnvSecretNode)
		}
	}
	return candidates
}

func (f *sourceFile) tsWeakConditionGuarded(cond, weak *sitter.Node, env *scope) bool {
	for _, candidate := range f.tsWeakSecretCandidates(weak, env) {
		if f.tsConditionGuardsEmptySecret(cond, candidate, env) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsWeakSecretGuarded(anchor, weak *sitter.Node, owner *sitter.Node, env *scope) bool {
	if anchor == nil || weak == nil {
		return false
	}
	if owner == nil {
		for p := anchor.Parent(); p != nil; p = p.Parent() {
			if isFunction(p) {
				owner = p
				break
			}
		}
	}
	candidates := f.tsWeakSecretCandidates(weak, env)
	if cond, consequence := f.tsEnclosingIfCondition(anchor); cond != nil && f.tsBlockRejectsEmptySecret(consequence, owner, env) {
		for _, candidate := range candidates {
			if f.tsConditionGuardsEmptySecret(cond, candidate, env) {
				return true
			}
		}
	}
	stmt := anchor
	for parent := anchor.Parent(); parent != nil; stmt, parent = parent, parent.Parent() {
		if kind(parent) != "statement_block" && kind(parent) != "program" {
			continue
		}
		steps := 0
		for prev := stmt.PrevNamedSibling(); prev != nil && steps < 32; prev, steps = prev.PrevNamedSibling(), steps+1 {
			if kind(prev) != "if_statement" {
				continue
			}
			if !f.tsBlockRejectsEmptySecret(prev.ChildByFieldName("consequence"), owner, env) {
				continue
			}
			for _, candidate := range candidates {
				if f.tsConditionGuardsEmptySecret(prev.ChildByFieldName("condition"), candidate, env) {
					return true
				}
			}
		}
	}
	return false
}

func (f *sourceFile) tsWeakSecretNodeIn(root *sitter.Node, env *scope) *sitter.Node {
	if root == nil || env == nil {
		return nil
	}
	var found *sitter.Node
	f.tsSubtree(root, func(n *sitter.Node) bool {
		if kind(n) == "identifier" {
			if b, ok := env.lookup(f.text(n)); ok && b.emptyEnvSecret {
				found = n
				return true
			}
		}
		if kind(n) == "binary_expression" {
			op := f.text(n.ChildByFieldName("operator"))
			if (op == "??" || op == "||") && f.tsEmptyEnvSecret(n, env, 0) {
				found = n
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsNodeMentionsWeak(n, weak *sitter.Node, env *scope) bool {
	if n == nil || weak == nil {
		return false
	}
	target := strings.TrimSpace(f.text(weak))
	found := false
	f.tsSubtree(n, func(cur *sitter.Node) bool {
		if cur.Id() == weak.Id() || strings.TrimSpace(f.text(cur)) == target || f.tsSameSecretExpr(cur, weak) {
			found = true
			return true
		}
		if kind(cur) == "identifier" {
			if b, ok := env.lookup(f.text(cur)); ok && b.emptyEnvSecret {
				if strings.Contains(target, f.text(cur)) || strings.Contains(f.text(cur), target) {
					found = true
					return true
				}
				for _, cand := range f.tsWeakSecretCandidates(cur, env) {
					if f.tsSameSecretExpr(cand, weak) {
						found = true
						return true
					}
				}
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsNodeMentionsHeader(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	found := false
	f.tsSubtree(n, func(cur *sitter.Node) bool {
		if kind(cur) == "member_expression" {
			if tsIsAuthHeaderName(f.text(cur.ChildByFieldName("property"))) {
				found = true
				return true
			}
		}
		if kind(cur) == "subscript_expression" {
			if lit := f.tsLiteralString(cur.ChildByFieldName("index"), env); lit != nil && tsIsAuthHeaderName(*lit) {
				found = true
				return true
			}
		}
		if kind(cur) == "string" {
			if lit := f.literal(cur); lit != nil && tsIsAuthHeaderName(*lit) {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsIsLiteralOperand(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil {
		return true
	}
	switch kind(n) {
	case "string", "template_string", "number", "bigint", "true", "false", "null", "undefined", "array", "regex":
		return true
	}
	return false
}

func (f *sourceFile) tsOperandIsSuppliedCredential(n, weak *sitter.Node, env *scope) bool {
	n = unwrapExpr(n)
	if n == nil || f.tsIsLiteralOperand(n) {
		return false
	}
	if f.tsNodeMentionsWeak(n, weak, env) || f.tsEmptyEnvSecret(n, env, 0) {
		return false
	}
	return true
}

func (f *sourceFile) tsExprIsWeakTruthyCheck(n, weak *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil || weak == nil {
		return false
	}
	if f.tsSameSecretExpr(n, weak) {
		return true
	}
	switch kind(n) {
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "identifier" && f.text(fn) == "Boolean" {
			return f.tsSameSecretExpr(first(n.ChildByFieldName("arguments")), weak)
		}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		switch op {
		case "!==", "!=":
			if f.tsSameSecretExpr(left, weak) && f.tsIsAbsentValue(right) {
				return true
			}
			if f.tsSameSecretExpr(right, weak) && f.tsIsAbsentValue(left) {
				return true
			}
		case ">":
			if kind(unwrapExpr(left)) == "member_expression" && f.text(unwrapExpr(left).ChildByFieldName("property")) == "length" &&
				f.tsSameSecretExpr(unwrapExpr(left).ChildByFieldName("object"), weak) &&
				f.text(unwrapExpr(right)) == "0" {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) tsCollectAndConjuncts(cond *sitter.Node, out *[]*sitter.Node) {
	cond = unwrapExpr(cond)
	if cond == nil {
		return
	}
	if kind(cond) == "binary_expression" && f.text(cond.ChildByFieldName("operator")) == "&&" {
		f.tsCollectAndConjuncts(cond.ChildByFieldName("left"), out)
		f.tsCollectAndConjuncts(cond.ChildByFieldName("right"), out)
		return
	}
	*out = append(*out, cond)
}

func (f *sourceFile) tsConditionHasAuthComparison(cond, weak *sitter.Node, env *scope) bool {
	if cond == nil || weak == nil {
		return false
	}
	hasAuthComparison := false
	f.tsSubtree(cond, func(n *sitter.Node) bool {
		switch kind(n) {
		case "binary_expression":
			switch f.text(n.ChildByFieldName("operator")) {
			case "===", "!==", "==", "!=":
				left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
				if f.tsNodeMentionsWeak(left, weak, env) && f.tsOperandIsSuppliedCredential(right, weak, env) {
					hasAuthComparison = true
					return true
				}
				if f.tsNodeMentionsWeak(right, weak, env) && f.tsOperandIsSuppliedCredential(left, weak, env) {
					hasAuthComparison = true
					return true
				}
			}
		case "call_expression":
			callee := f.tsResolvedName(unwrapExpr(n.ChildByFieldName("function")), env)
			lower := strings.ToLower(callee)
			if strings.Contains(lower, "compare") || strings.Contains(lower, "equal") || tsAuthCallName(callee) {
				hasWeak, hasSupplied := false, false
				for arg := range children(n.ChildByFieldName("arguments")) {
					if f.tsNodeMentionsWeak(arg, weak, env) {
						hasWeak = true
					} else if f.tsOperandIsSuppliedCredential(arg, weak, env) {
						hasSupplied = true
					}
				}
				if hasWeak && hasSupplied {
					hasAuthComparison = true
					return true
				}
			}
		}
		return false
	})
	return hasAuthComparison
}

func (f *sourceFile) tsConditionGatesRejectionOnWeak(cond, weak *sitter.Node, env *scope) bool {
	var conjuncts []*sitter.Node
	f.tsCollectAndConjuncts(cond, &conjuncts)
	if len(conjuncts) < 2 {
		return false
	}
	hasWeakTruthy := false
	hasAuthCheck := false
	for _, part := range conjuncts {
		if f.tsExprIsWeakTruthyCheck(part, weak) {
			hasWeakTruthy = true
			continue
		}
		if f.tsConditionHasAuthComparison(part, weak, env) {
			hasAuthCheck = true
		}
	}
	return hasWeakTruthy && hasAuthCheck
}

func (f *sourceFile) tsEnclosingIfGuardsWeakTruthy(ifStmt, weak, owner *sitter.Node, env *scope) bool {
	for p := ifStmt.Parent(); p != nil; p = p.Parent() {
		if isFunction(p) || kind(p) == "class_declaration" || kind(p) == "class" {
			return false
		}
		if kind(p) == "if_statement" {
			consequence := p.ChildByFieldName("consequence")
			if consequence == nil || ifStmt.StartByte() < consequence.StartByte() || ifStmt.EndByte() > consequence.EndByte() {
				continue
			}
			var conjuncts []*sitter.Node
			f.tsCollectAndConjuncts(p.ChildByFieldName("condition"), &conjuncts)
			guardsWeak := false
			for _, part := range conjuncts {
				if f.tsExprIsWeakTruthyCheck(part, weak) {
					guardsWeak = true
					break
				}
			}
			if !guardsWeak {
				continue
			}
			// If the enclosing `if (secret)` has a fail-closed `else` branch,
			// the empty-secret path rejects instead of failing open.
			if alt := p.ChildByFieldName("alternative"); alt != nil {
				if kind(alt) == "else_clause" {
					alt = first(alt)
				}
				if f.tsBlockRejectsEmptySecret(alt, owner, env) || f.rejectsAuthentication(alt, owner, env) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (f *sourceFile) tsIsAuthGuardFunction(fn *sitter.Node, env *scope) bool {
	if fn == nil || !isFunction(fn) {
		return false
	}
	name := strings.ToLower(f.tsAuthFunctionName(fn))
	for _, marker := range []string{
		"auth", "verify", "checktoken", "requiretoken", "validatetoken",
		"gate", "guard", "middleware", "bearer", "apikey", "protect",
	} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	names := make(map[string]bool)
	if params := fn.ChildByFieldName("parameters"); params != nil {
		for p := range children(params) {
			f.tsAddPatternNames(p, names)
		}
	}
	if single := fn.ChildByFieldName("parameter"); single != nil {
		f.tsAddPatternNames(single, names)
	}
	for param := range names {
		switch strings.ToLower(param) {
		case "req", "request", "res", "response", "reply", "next", "headers",
			"authorization", "token", "accesstoken", "apikey", "bearer", "auth", "credentials", "ctx", "c":
			return true
		}
	}
	if body := fn.ChildByFieldName("body"); body != nil {
		if f.tsNodeMentionsHeader(body, env) || f.rejectsAuthentication(body, fn, env) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsConditionFalsyWeakSecret(cond *sitter.Node, env *scope) *sitter.Node {
	cond = unwrapExpr(cond)
	if cond == nil {
		return nil
	}
	switch kind(cond) {
	case "unary_expression":
		if f.text(cond.ChildByFieldName("operator")) != "!" {
			return nil
		}
		arg := unwrapExpr(cond.ChildByFieldName("argument"))
		if arg != nil && f.tsEmptyEnvSecret(arg, env, 0) {
			return arg
		}
	case "binary_expression":
		op := f.text(cond.ChildByFieldName("operator"))
		if op != "===" && op != "==" {
			return nil
		}
		left, right := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		if f.tsIsAbsentValue(right) && f.tsEmptyEnvSecret(left, env, 0) {
			return unwrapExpr(left)
		}
		if f.tsIsAbsentValue(left) && f.tsEmptyEnvSecret(right, env, 0) {
			return unwrapExpr(right)
		}
	}
	return nil
}

func (f *sourceFile) tsBlockFailOpenAllows(block *sitter.Node) bool {
	if block == nil {
		return false
	}
	allows := false
	f.tsSubtree(block, func(n *sitter.Node) bool {
		switch kind(n) {
		case "return_statement":
			expr := unwrapExpr(first(n))
			if expr != nil && kind(expr) == "true" {
				allows = true
				return true
			}
		case "call_expression":
			fn := unwrapExpr(n.ChildByFieldName("function"))
			name := ""
			if kind(fn) == "identifier" {
				name = f.text(fn)
			} else if kind(fn) == "member_expression" {
				name = f.text(fn.ChildByFieldName("property"))
			}
			if name == "next" || name == "callNext" || name == "call_next" {
				allows = true
				return true
			}
		}
		return false
	})
	return allows
}

func (f *sourceFile) inspectTSFailOpenGuard(ifStmt, owner *sitter.Node, env *scope) {
	if ifStmt == nil || kind(ifStmt) != "if_statement" {
		return
	}
	cond := ifStmt.ChildByFieldName("condition")
	consequence := ifStmt.ChildByFieldName("consequence")
	if cond == nil || consequence == nil {
		return
	}
	if owner == nil {
		owner = f.tsEnclosingFunction(ifStmt)
	}
	if !f.tsIsAuthGuardFunction(owner, env) {
		return
	}
	if weak := f.tsConditionFalsyWeakSecret(cond, env); weak != nil && f.tsBlockFailOpenAllows(consequence) {
		f.recordTransportAuthIssue(ruleAuthFailOpenSecret, "auth_fail_open_secret", ifStmt,
			"Environment secret defaults to an empty string and a fail-open guard permits requests when it is unset.",
			strings.TrimSpace(f.text(weak)))
		return
	}
	if !f.tsBlockRejectsEmptySecret(consequence, owner, env) && !f.rejectsAuthentication(consequence, owner, env) {
		return
	}
	weak := f.tsWeakSecretNodeIn(cond, env)
	if weak == nil {
		return
	}
	gated := f.tsConditionGatesRejectionOnWeak(cond, weak, env) ||
		(f.tsConditionHasAuthComparison(cond, weak, env) && f.tsEnclosingIfGuardsWeakTruthy(ifStmt, weak, owner, env))
	if !gated {
		return
	}
	if f.tsWeakConditionGuarded(cond, weak, env) || f.tsWeakSecretGuarded(ifStmt, weak, owner, env) {
		return
	}
	f.recordTransportAuthIssue(ruleAuthFailOpenSecret, "auth_fail_open_secret", ifStmt,
		"Environment secret defaults to an empty string and an auth rejection branch is bypassed when it is unset.",
		strings.TrimSpace(f.text(weak)))
}

func tsAuthKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "cursor", "next_token", "page_token", "continuation_token", "offset", "limit":
		return false
	case "access_token", "access-token", "token", "auth_token", "auth-token",
		"bearer", "jwt", "api_key", "apikey", "api-key", "auth":
		return true
	}
	return false
}

func (f *sourceFile) tsQueryTokenExpr(n *sitter.Node, env *scope, depth int) (string, *sitter.Node) {
	if n == nil || depth > 8 || env == nil {
		return "", nil
	}
	n = unwrapExpr(n)
	if n == nil {
		return "", nil
	}
	switch kind(n) {
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" {
			method := f.text(fn.ChildByFieldName("property"))
			obj := unwrapExpr(fn.ChildByFieldName("object"))
			switch method {
			case "get":
				if kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "searchParams" {
					keyNode := first(n.ChildByFieldName("arguments"))
					if key := f.tsLiteralString(keyNode, env); key != nil && tsAuthKey(*key) {
						return strings.ToLower(strings.TrimSpace(*key)), n
					}
				}
				if kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "query" {
					keyNode := first(n.ChildByFieldName("arguments"))
					if key := f.tsLiteralString(keyNode, env); key != nil && tsAuthKey(*key) {
						return strings.ToLower(strings.TrimSpace(*key)), n
					}
				}
			case "query":
				keyNode := first(n.ChildByFieldName("arguments"))
				if key := f.tsLiteralString(keyNode, env); key != nil && tsAuthKey(*key) {
					receiver := strings.ToLower(f.text(obj))
					if strings.Contains(receiver, "req") || strings.Contains(receiver, "request") || strings.HasSuffix(receiver, "$") {
						return strings.ToLower(strings.TrimSpace(*key)), n
					}
				}
			}
		}
		if kind(fn) == "identifier" {
			switch f.text(fn) {
			case "String", "String.fromCharCode":
				return f.tsQueryTokenExpr(first(n.ChildByFieldName("arguments")), env, depth+1)
			}
		}
	case "member_expression":
		prop := strings.ToLower(strings.TrimSpace(f.text(n.ChildByFieldName("property"))))
		if !tsAuthKey(prop) {
			return "", nil
		}
		obj := unwrapExpr(n.ChildByFieldName("object"))
		if kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "query" {
			return prop, n
		}
	case "subscript_expression":
		obj := unwrapExpr(n.ChildByFieldName("object"))
		if kind(obj) == "member_expression" && f.text(obj.ChildByFieldName("property")) == "query" {
			keyNode := n.ChildByFieldName("index")
			if key := f.tsLiteralString(keyNode, env); key != nil && tsAuthKey(*key) {
				return strings.ToLower(strings.TrimSpace(*key)), n
			}
		}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op == "??" || op == "||" {
			if key, loc := f.tsQueryTokenExpr(n.ChildByFieldName("left"), env, depth+1); loc != nil {
				return key, loc
			}
			return f.tsQueryTokenExpr(n.ChildByFieldName("right"), env, depth+1)
		}
	}
	return "", nil
}

func (f *sourceFile) tsResolvedName(n *sitter.Node, env *scope) string {
	if n == nil {
		return ""
	}
	raw := strings.TrimSpace(f.text(n))
	if env == nil {
		return raw
	}
	first, rest, dotted := strings.Cut(raw, ".")
	b, ok := env.lookup(first)
	if !ok || b.qualified == "" {
		return raw
	}
	if dotted {
		return b.qualified + "." + rest
	}
	return b.qualified
}

func tsAuthCallName(name string) bool {
	name = strings.ToLower(name)
	if idx := strings.LastIndexByte(name, '.'); idx >= 0 {
		name = name[idx+1:]
	}
	for _, marker := range []string{
		"auth", "verify", "valid", "check", "compare", "token", "secret",
		"credential", "bearer", "jwt", "decode", "introspect", "login",
	} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func tsReturnAuthName(name string) bool {
	name = strings.ToLower(name)
	for _, marker := range []string{"auth", "verify", "valid", "check", "credential", "bearer", "login"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func tsIsAuthHeaderName(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "authorization", "x-api-key", "api-key", "x-auth-token", "auth-token",
		"x-access-token", "access-token", "x-bearer-token", "bearer-token":
		return true
	}
	return false
}

func (f *sourceFile) tsHeaderNameLiteral(n *sitter.Node, env *scope) string {
	n = unwrapExpr(n)
	if n == nil {
		return ""
	}
	if lit := f.tsLiteralString(n, env); lit != nil && tsIsAuthHeaderName(*lit) {
		return strings.ToLower(strings.TrimSpace(*lit))
	}
	return ""
}

func (f *sourceFile) tsCallIsAuth(call *sitter.Node, env *scope) bool {
	if call == nil || kind(call) != "call_expression" {
		return false
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	args := call.ChildByFieldName("arguments")
	if kind(fn) == "member_expression" {
		method := f.text(fn.ChildByFieldName("property"))
		switch method {
		case "setHeader", "set", "header", "append", "appendHeader", "setHeaderValue":
			if f.tsHeaderNameLiteral(first(args), env) != "" {
				return true
			}
		case "get", "query":
			// Extraction helper calls themselves are not auth checks.
			return false
		}
	}
	return tsAuthCallName(f.tsResolvedName(fn, env))
}

func (f *sourceFile) tsIsNormalizationCall(call *sitter.Node) bool {
	if call == nil || kind(call) != "call_expression" {
		return false
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	if kind(fn) == "identifier" {
		switch f.text(fn) {
		case "String", "Number", "Boolean", "encodeURIComponent", "decodeURIComponent":
			return true
		}
	}
	if kind(fn) == "member_expression" {
		switch f.text(fn.ChildByFieldName("property")) {
		case "trim", "trimStart", "trimEnd", "toString", "toLowerCase", "toUpperCase", "slice", "substring", "valueOf":
			return true
		}
	}
	return false
}

func (f *sourceFile) tsAuthUseContext(node *sitter.Node, env *scope) bool {
	cur := node
	for depth := 0; cur != nil && depth < 24; depth++ {
		parent := cur.Parent()
		if parent == nil {
			return false
		}
		switch kind(parent) {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression",
			"await_expression", "template_string", "template_substitution":
			cur = parent
			continue
		case "binary_expression":
			op := f.text(parent.ChildByFieldName("operator"))
			switch op {
			case "===", "!==", "==", "!=", "<", ">", "<=", ">=":
				return true
			case "||", "&&", "??", "+":
				cur = parent
				continue
			default:
				return false
			}
		case "arguments":
			call := parent.Parent()
			if call == nil || kind(call) != "call_expression" {
				return false
			}
			if f.tsCallIsAuth(call, env) {
				return true
			}
			if fn := unwrapExpr(call.ChildByFieldName("function")); kind(fn) == "member_expression" {
				switch f.text(fn.ChildByFieldName("property")) {
				case "includes", "has", "hasOwnProperty":
					receiver := strings.ToLower(f.text(fn.ChildByFieldName("object")))
					for _, marker := range []string{"auth", "token", "secret", "allowed", "valid", "key", "jwt", "bearer"} {
						if strings.Contains(receiver, marker) {
							return true
						}
					}
				}
			}
			if f.tsIsNormalizationCall(call) {
				cur = call
				continue
			}
			return false
		case "call_expression":
			if f.tsCallIsAuth(parent, env) {
				return true
			}
			if f.tsIsNormalizationCall(parent) {
				cur = parent
				continue
			}
			return false
		case "member_expression", "subscript_expression":
			cur = parent
			continue
		case "if_statement", "ternary_expression":
			// A bare presence/falsiness check (`if (!rawToken) return ...`) is
			// not itself an authorization check; comparisons and verifier calls
			// inside the condition return true above.
			return false
		case "return_statement":
			for anc := parent.Parent(); anc != nil; anc = anc.Parent() {
				if isFunction(anc) {
					name := ""
					if n := anc.ChildByFieldName("name"); n != nil {
						name = f.text(n)
					}
					return tsReturnAuthName(name)
				}
			}
			return false
		case "variable_declarator":
			return false
		case "assignment_expression":
			left := unwrapExpr(parent.ChildByFieldName("left"))
			if kind(left) == "member_expression" {
				if tsIsAuthHeaderName(f.text(left.ChildByFieldName("property"))) {
					return true
				}
			}
			if kind(left) == "subscript_expression" {
				if lit := f.literal(f.constantValue(left.ChildByFieldName("index"))); lit != nil && tsIsAuthHeaderName(*lit) {
					return true
				}
			}
			return false
		case "pair":
			key := parent.ChildByFieldName("key")
			if key != nil {
				if lit := f.literal(f.constantValue(key)); lit != nil && tsIsAuthHeaderName(*lit) {
					return true
				}
				if tsIsAuthHeaderName(f.text(key)) {
					return true
				}
			}
			return false
		case "expression_statement", "statement_block", "function_declaration", "function_expression",
			"arrow_function", "method_definition", "program":
			return false
		default:
			cur = parent
		}
	}
	return false
}

func tsIsCallbackOrMagicLinkPath(route string) bool {
	lower := strings.ToLower(strings.TrimSpace(route))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"/auth/callback", "/oauth/callback", "/login/callback", "/signin/callback",
		"/magic-link", "/magic_link", "/verify-email", "/verify_email",
		"/confirm-email", "/confirm_email", "/reset-password", "/reset_password",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "/callback" || strings.HasSuffix(lower, "/callback")
}

func tsIsCallbackOrMagicLinkName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"callback", "magiclink", "magic_link", "signinlink", "sign_in_link",
		"loginlink", "login_link", "emaillink", "email_link",
		"verifyemail", "verify_email", "confirmemail", "confirm_email",
		"resetpassword", "reset_password", "redeemlink", "redeem_link",
		"onetimelink", "one_time_link",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsConditionMatchesRouteLiteral(cond *sitter.Node, env *scope, match func(string) bool) bool {
	cond = unwrapExpr(cond)
	if cond == nil {
		return false
	}
	// Do not treat negated path checks (`url.pathname !== "/auth/callback"` or
	// `!url.pathname.startsWith("/auth/callback")`) as matching the route.
	if kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!" {
		return false
	}
	matched := false
	f.tsSubtree(cond, func(cur *sitter.Node) bool {
		if kind(cur) == "binary_expression" {
			op := f.text(cur.ChildByFieldName("operator"))
			if op == "!==" || op == "!=" {
				return false
			}
			if op == "===" || op == "==" {
				for _, side := range []*sitter.Node{cur.ChildByFieldName("left"), cur.ChildByFieldName("right")} {
					if lit := f.tsLiteralString(side, env); lit != nil && match(*lit) {
						matched = true
						return true
					}
				}
			}
			return false
		}
		if kind(cur) == "call_expression" {
			// Skip negated calls like `!url.pathname.startsWith(...)`.
			if p := cur.Parent(); p != nil && kind(p) == "unary_expression" && f.text(p.ChildByFieldName("operator")) == "!" {
				return false
			}
			fn := unwrapExpr(cur.ChildByFieldName("function"))
			if kind(fn) == "member_expression" {
				switch f.text(fn.ChildByFieldName("property")) {
				case "startsWith", "endsWith", "includes":
					if lit := f.tsLiteralString(first(cur.ChildByFieldName("arguments")), env); lit != nil && match(*lit) {
						matched = true
						return true
					}
				}
			}
		}
		return false
	})
	return matched
}

func (f *sourceFile) tsBlockHasMagicLinkRedemption(block *sitter.Node) bool {
	if block == nil {
		return false
	}
	redemption := false
	f.tsSubtree(block, func(cur *sitter.Node) bool {
		switch kind(cur) {
		case "call_expression":
			callee := strings.ToLower(f.text(cur.ChildByFieldName("function")))
			for _, marker := range []string{"linktoken", "magiclink", "pendinglink", "signinlink", "loginlink", "verifyemail", "resettoken"} {
				if strings.Contains(callee, marker) {
					redemption = true
					return true
				}
			}
		case "string", "template_string":
			if lit := f.literal(cur); lit != nil {
				lower := strings.ToLower(*lit)
				for _, phrase := range []string{"sign-in link", "signin link", "magic link", "login link", "verification link", "reset link", "one-time link"} {
					if strings.Contains(lower, phrase) {
						redemption = true
						return true
					}
				}
			}
		}
		return false
	})
	return redemption
}

func (f *sourceFile) tsInMagicLinkOrAuthCallback(n *sitter.Node, env *scope) bool {
	var routeBlock *sitter.Node
	for p := n; p != nil; p = p.Parent() {
		if kind(p) == "if_statement" {
			consequence := p.ChildByFieldName("consequence")
			if consequence != nil && n.StartByte() >= consequence.StartByte() && n.EndByte() <= consequence.EndByte() {
				cond := p.ChildByFieldName("condition")
				if f.tsConditionMatchesRouteLiteral(cond, env, tsIsCallbackOrMagicLinkPath) {
					return true
				}
				if routeBlock == nil && f.tsConditionMatchesRouteLiteral(cond, env, func(s string) bool {
					return strings.HasPrefix(strings.TrimSpace(s), "/")
				}) {
					routeBlock = consequence
				}
			}
		}
		if isFunction(p) {
			break
		}
	}
	fn := f.tsEnclosingFunction(n)
	if fn != nil {
		if tsIsCallbackOrMagicLinkName(f.tsAuthFunctionName(fn)) {
			return true
		}
		// Check enclosing route registration call such as app.get("/auth/callback", async (req) => ...).
		if args := fn.Parent(); args != nil && kind(args) == "arguments" {
			if call := args.Parent(); call != nil && kind(call) == "call_expression" {
				if firstArg := first(args); firstArg != nil {
					if lit := f.tsLiteralString(firstArg, env); lit != nil && tsIsCallbackOrMagicLinkPath(*lit) {
						return true
					}
				}
			}
		}
		scanScope := routeBlock
		if scanScope == nil {
			scanScope = fn.ChildByFieldName("body")
		}
		if f.tsBlockHasMagicLinkRedemption(scanScope) {
			return true
		}
	}
	return false
}

func (f *sourceFile) inspectTSQueryTokenExtraction(n *sitter.Node, env *scope) {
	key, loc := f.tsQueryTokenExpr(n, env, 0)
	if loc == nil || loc.Id() != n.Id() {
		return
	}
	if f.tsInMagicLinkOrAuthCallback(n, env) {
		return
	}
	if !f.tsAuthUseContext(n, env) {
		return
	}
	f.recordTransportAuthIssue(ruleOAuthQueryToken, "oauth_query_token", n,
		"Authentication token is read from query parameter "+key+" and used for authorization.",
		strings.TrimSpace(f.text(n)))
}

func (f *sourceFile) inspectTSQueryTokenReference(n *sitter.Node, b binding, env *scope) {
	if b.queryTokenKey == "" || b.queryTokenLoc == nil {
		return
	}
	if f.tsInMagicLinkOrAuthCallback(n, env) {
		return
	}
	if !f.tsAuthUseContext(n, env) {
		return
	}
	f.recordTransportAuthIssueAt(ruleOAuthQueryToken, "oauth_query_token", *b.queryTokenLoc,
		"Authentication token is read from query parameter "+b.queryTokenKey+" and used for authorization.",
		b.queryTokenKey)
}

func (f *sourceFile) tsJWTKind(n *sitter.Node, env *scope) string {
	if n == nil || kind(n) != "call_expression" {
		return ""
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	switch kind(fn) {
	case "identifier":
		if f.text(fn) == "jwtVerify" {
			return "jwtVerify"
		}
	case "member_expression":
		prop := f.text(fn.ChildByFieldName("property"))
		obj := unwrapExpr(fn.ChildByFieldName("object"))
		raw := strings.ToLower(f.text(obj))
		resolved := strings.ToLower(f.tsResolvedName(fn, env))
		if prop == "jwtVerify" {
			return "jwtVerify"
		}
		if prop == "verify" || prop == "decode" {
			if strings.Contains(raw, "jwt") || strings.Contains(raw, "jose") ||
				strings.Contains(resolved, "jsonwebtoken") || strings.Contains(resolved, "jose") ||
				strings.Contains(resolved, "jwt.") || strings.HasPrefix(resolved, "jwt") {
				return prop
			}
		}
	}
	return ""
}

func tsConfigLikeText(text string) bool {
	lower := strings.ToLower(text)
	for _, token := range []string{"config", "setting", "environ", "environment", "env", "cfg", "option", "constant", "expected", "oauth", "issuer"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func tsHasUntrustedContainerSegment(text string) bool {
	for _, seg := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) {
		switch seg {
		case "claims", "claim", "payload", "token", "decoded", "request", "req", "headers", "header", "body", "params", "query":
			return true
		}
	}
	return false
}

func (f *sourceFile) tsIsConfigLikeExpr(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil {
		return false
	}
	if tsHasUntrustedContainerSegment(f.text(n)) {
		return false
	}
	switch kind(n) {
	case "this":
		return true
	case "member_expression", "subscript_expression":
		return f.tsIsConfigLikeExpr(n.ChildByFieldName("object")) || tsConfigLikeText(f.text(n))
	case "call_expression":
		return f.tsIsConfigLikeExpr(n.ChildByFieldName("function")) || tsConfigLikeText(f.text(n))
	case "identifier":
		return tsConfigLikeText(f.text(n))
	}
	return tsConfigLikeText(f.text(n))
}

func tsConfiguredAudienceIdentifierName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{"aud", "audience", "resource", "client", "expected", "config", "env", "setting", "issuer", "server", "url", "uri", "claim", "token"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return name == strings.ToUpper(name) && name != strings.ToLower(name)
}

func (f *sourceFile) tsExprLooksLikeClaimAudienceRead(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	found := false
	f.tsSubtree(n, func(cur *sitter.Node) bool {
		switch kind(cur) {
		case "member_expression":
			prop := strings.ToLower(strings.TrimSpace(f.text(cur.ChildByFieldName("property"))))
			if tsAudienceKeySet[prop] && !f.tsIsConfigLikeExpr(cur.ChildByFieldName("object")) {
				found = true
				return true
			}
		case "subscript_expression":
			if lit := f.tsLiteralString(cur.ChildByFieldName("index"), env); lit != nil &&
				tsAudienceKeySet[strings.ToLower(strings.TrimSpace(*lit))] &&
				!f.tsIsConfigLikeExpr(cur.ChildByFieldName("object")) {
				found = true
				return true
			}
		case "call_expression":
			fn := unwrapExpr(cur.ChildByFieldName("function"))
			if kind(fn) == "member_expression" && strings.EqualFold(f.text(fn.ChildByFieldName("property")), "get") {
				if lit := f.tsLiteralString(first(cur.ChildByFieldName("arguments")), env); lit != nil &&
					tsAudienceKeySet[strings.ToLower(strings.TrimSpace(*lit))] &&
					!f.tsIsConfigLikeExpr(fn.ChildByFieldName("object")) {
					found = true
					return true
				}
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsAudienceOptionValue(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 8 || env == nil {
		return false
	}
	resolved := f.tsConstNode(n, env)
	if resolved == nil {
		return false
	}
	return f.tsAudienceOptionResolved(resolved, env, depth)
}

func (f *sourceFile) tsAudienceOptionResolved(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 8 || env == nil {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil || f.tsExprLooksLikeClaimAudienceRead(n, env) {
		return false
	}
	switch kind(n) {
	case "undefined", "null", "true", "false", "number", "bigint", "regex":
		return false
	case "string":
		lit := f.literal(n)
		return lit != nil && strings.TrimSpace(*lit) != ""
	case "template_string":
		if lit := f.literal(n); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		raw := strings.TrimSpace(f.text(n))
		return raw != "" && raw != "``"
	case "identifier":
		if tsConfiguredAudienceIdentifierName(f.text(n)) {
			return true
		}
		if b, ok := env.lookup(f.text(n)); ok && (b.importedName != "" || b.ref.file != "") {
			return tsConfiguredAudienceIdentifierName(b.importedName) || b.ref.file != ""
		}
		return false
	case "member_expression", "subscript_expression":
		return f.tsIsConfigLikeExpr(n)
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		return kind(fn) == "member_expression" && f.tsIsConfigLikeExpr(fn.ChildByFieldName("object"))
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) == "+" {
			return f.tsAudienceOptionValue(n.ChildByFieldName("left"), env, depth+1) &&
				f.tsAudienceOptionValue(n.ChildByFieldName("right"), env, depth+1)
		}
		return false
	case "array":
		count := 0
		valid := true
		for item := range children(n) {
			count++
			if !f.tsAudienceOptionValue(item, env, depth+1) {
				valid = false
			}
		}
		return count > 0 && valid
	case "conditional_expression":
		return f.tsAudienceOptionValue(n.ChildByFieldName("consequence"), env, depth+1) &&
			f.tsAudienceOptionValue(n.ChildByFieldName("alternative"), env, depth+1)
	}
	return false
}

func (f *sourceFile) tsResourceOptionUnavailable(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 8 || env == nil {
		return true
	}
	resolved := f.tsConstNode(n, env)
	if resolved == nil {
		return true
	}
	n = f.tsUnwrapAudienceExpr(resolved)
	if n == nil || f.tsExprLooksLikeClaimAudienceRead(n, env) {
		return true
	}
	switch kind(n) {
	case "undefined", "null", "true", "false", "number", "bigint", "regex":
		return true
	case "string":
		lit := f.literal(n)
		return lit == nil || strings.TrimSpace(*lit) == ""
	case "template_string":
		if lit := f.literal(n); lit != nil {
			return strings.TrimSpace(*lit) == ""
		}
		raw := strings.TrimSpace(f.text(n))
		return raw == "" || raw == "``"
	case "identifier":
		if tsConfiguredAudienceIdentifierName(f.text(n)) {
			return false
		}
		if b, ok := env.lookup(f.text(n)); ok && (b.importedName != "" || b.ref.file != "") {
			return !tsConfiguredAudienceIdentifierName(b.importedName) && b.ref.file == ""
		}
		return true
	case "member_expression", "subscript_expression":
		return false
	case "new_expression":
		return false
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) == "+" {
			return f.tsResourceOptionUnavailable(n.ChildByFieldName("left"), env, depth+1) ||
				f.tsResourceOptionUnavailable(n.ChildByFieldName("right"), env, depth+1)
		}
		return true
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		return kind(fn) != "member_expression" || !f.tsIsConfigLikeExpr(fn.ChildByFieldName("object"))
	}
	return true
}

func (f *sourceFile) tsObjectHasAudienceOption(obj fields, env *scope) bool {
	for _, key := range []string{"audience", "expectedResource", "resourceMetadataUrl"} {
		v := obj.values[key]
		if v == nil {
			continue
		}
		if key == "audience" {
			if f.tsAudienceOptionValue(v, env, 0) {
				return true
			}
			continue
		}
		if !f.tsResourceOptionUnavailable(v, env, 0) {
			return true
		}
	}
	return false
}

// tsObjectNodeHasAudienceOption inspects an object literal for configured
// audience/resource options, including conditional object spreads such as
// `...(configuredAudience !== undefined && { audience: configuredAudience })`.
func (f *sourceFile) tsObjectNodeHasAudienceOption(objNode *sitter.Node, env *scope, depth int) bool {
	if objNode == nil || depth > 4 {
		return false
	}
	objNode = unwrapExpr(f.tsConstNode(objNode, env))
	if objNode == nil || kind(objNode) != "object" {
		return false
	}
	if f.tsObjectHasAudienceOption(f.object(objNode), env) {
		return true
	}
	for item := range children(objNode) {
		if item.Kind() != "spread_element" {
			continue
		}
		if f.tsSpreadExprHasAudienceOption(first(item), env, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsSpreadExprHasAudienceOption(expr *sitter.Node, env *scope, depth int) bool {
	if expr == nil || depth > 6 {
		return false
	}
	expr = unwrapExpr(expr)
	if expr == nil {
		return false
	}
	switch kind(expr) {
	case "object":
		return f.tsObjectNodeHasAudienceOption(expr, env, depth+1)
	case "identifier":
		resolved := f.tsConstNode(expr, env)
		if resolved != nil && resolved.Id() != expr.Id() {
			return f.tsSpreadExprHasAudienceOption(resolved, env, depth+1)
		}
	case "binary_expression":
		op := f.text(expr.ChildByFieldName("operator"))
		if op == "&&" || op == "||" || op == "??" {
			return f.tsSpreadExprHasAudienceOption(expr.ChildByFieldName("right"), env, depth+1) ||
				f.tsSpreadExprHasAudienceOption(expr.ChildByFieldName("left"), env, depth+1)
		}
	case "ternary_expression":
		return f.tsSpreadExprHasAudienceOption(expr.ChildByFieldName("consequence"), env, depth+1) ||
			f.tsSpreadExprHasAudienceOption(expr.ChildByFieldName("alternative"), env, depth+1)
	}
	return false
}

func (f *sourceFile) tsCallHasAudienceOption(n *sitter.Node, env *scope) bool {
	if n == nil || kind(n) != "call_expression" {
		return false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	callee := strings.ToLower(f.tsResolvedName(fn, env))
	if callee == "" {
		callee = strings.ToLower(f.text(fn))
	}
	for _, marker := range []string{"jwt", "verify", "decode", "bearer", "introspect", "validate"} {
		if strings.Contains(callee, marker) {
			for arg := range children(n.ChildByFieldName("arguments")) {
				resolved := f.tsConstNode(arg, env)
				if resolved == nil || kind(unwrapExpr(resolved)) != "object" {
					continue
				}
				if f.tsObjectNodeHasAudienceOption(resolved, env, 0) {
					return true
				}
			}
			break
		}
	}
	return false
}

var tsAudienceKeySet = map[string]bool{
	"aud": true, "audience": true, "resource": true, "client_id": true, "clientid": true,
}

var tsActiveKeySet = map[string]bool{"active": true}

func (f *sourceFile) tsUnwrapAudienceExpr(n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && depth < 8; depth++ {
		n = unwrapExpr(n)
		if n != nil && kind(n) == "await_expression" {
			n = first(n)
			continue
		}
		break
	}
	return n
}

func tsClaimsProducerName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{"verify", "decode", "introspect", "jwt", "jwks", "claims", "authinfo", "auth_info"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.Contains(lower, "token") {
		for _, marker := range []string{"parse", "info", "lookup", "exchange", "inspect", "validate", "check"} {
			if strings.Contains(lower, marker) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) tsProducesClaims(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "call_expression":
		if f.tsJWTKind(n, env) != "" {
			return true
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" {
			prop := strings.ToLower(f.text(fn.ChildByFieldName("property")))
			if prop == "json" || prop == "get_json" || prop == "then" {
				if f.tsProducesClaims(fn.ChildByFieldName("object"), env, depth+1) {
					return true
				}
			}
		}
		name := strings.ToLower(f.tsResolvedName(fn, env))
		if name == "" {
			name = strings.ToLower(f.text(fn))
		}
		if tsClaimsProducerName(name) {
			return true
		}
		for arg := range children(n.ChildByFieldName("arguments")) {
			if strings.Contains(strings.ToLower(f.text(arg)), "introspect") {
				return true
			}
		}
	case "member_expression", "subscript_expression":
		return f.tsProducesClaims(n.ChildByFieldName("object"), env, depth+1)
	}
	return false
}

func (f *sourceFile) tsRHSProducesClaims(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if kind(n) == "identifier" && holders[f.text(n)] {
		return true
	}
	if f.tsProducesClaims(n, env, 0) {
		return true
	}
	switch kind(n) {
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" {
			prop := strings.ToLower(f.text(fn.ChildByFieldName("property")))
			if prop == "json" || prop == "get_json" || prop == "then" {
				return f.tsRHSProducesClaims(fn.ChildByFieldName("object"), holders, env, depth+1)
			}
		}
	case "member_expression", "subscript_expression":
		return f.tsRHSProducesClaims(n.ChildByFieldName("object"), holders, env, depth+1)
	}
	return false
}

func (f *sourceFile) tsExprRootedInClaimSource(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "identifier":
		return holders[f.text(n)]
	case "member_expression", "subscript_expression":
		return f.tsExprRootedInClaimSource(n.ChildByFieldName("object"), holders, env, depth+1)
	case "call_expression":
		return f.tsJWTKind(n, env) != "" || f.tsProducesClaims(n, env, 0)
	}
	return false
}

func (f *sourceFile) tsExprFieldAccess(n *sitter.Node, keys map[string]bool, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "identifier":
		return keys[strings.ToLower(f.text(n))] && holders[f.text(n)]
	case "member_expression":
		prop := strings.ToLower(strings.TrimSpace(f.text(n.ChildByFieldName("property"))))
		return keys[prop] && f.tsExprRootedInClaimSource(n.ChildByFieldName("object"), holders, env, depth+1)
	case "subscript_expression":
		if lit := f.tsLiteralString(n.ChildByFieldName("index"), env); lit != nil && keys[strings.ToLower(strings.TrimSpace(*lit))] {
			return f.tsExprRootedInClaimSource(n.ChildByFieldName("object"), holders, env, depth+1)
		}
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" && strings.EqualFold(f.text(fn.ChildByFieldName("property")), "get") {
			if lit := f.tsLiteralString(first(n.ChildByFieldName("arguments")), env); lit != nil && keys[strings.ToLower(strings.TrimSpace(*lit))] {
				return f.tsExprRootedInClaimSource(fn.ChildByFieldName("object"), holders, env, depth+1)
			}
		}
	}
	return false
}

func (f *sourceFile) tsAddPatternNames(n *sitter.Node, out map[string]bool) {
	if n == nil {
		return
	}
	switch kind(n) {
	case "identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern":
		out[f.text(n)] = true
	case "required_parameter", "optional_parameter":
		if pattern := n.ChildByFieldName("pattern"); pattern != nil {
			f.tsAddPatternNames(pattern, out)
		} else if name := n.ChildByFieldName("name"); name != nil {
			f.tsAddPatternNames(name, out)
		}
	case "assignment_pattern", "object_assignment_pattern":
		f.tsAddPatternNames(n.ChildByFieldName("left"), out)
	case "pair_pattern":
		f.tsAddPatternNames(n.ChildByFieldName("value"), out)
	case "rest_pattern":
		f.tsAddPatternNames(first(n), out)
	case "array_pattern", "object_pattern":
		for child := range children(n) {
			f.tsAddPatternNames(child, out)
		}
	}
}

func tsImplicitClaimHolderName(name string) bool {
	switch strings.ToLower(name) {
	case "authinfo", "auth_info", "claims", "payload", "tokeninfo", "token_info",
		"decoded", "verification", "jwtclaims", "jwt_claims":
		return true
	}
	return false
}

func (f *sourceFile) tsCollectClaimHolders(root *sitter.Node, env *scope) map[string]bool {
	holders := make(map[string]bool)
	if root == nil {
		return holders
	}
	scopeNode := root
	for scopeNode != nil && !isFunction(scopeNode) {
		scopeNode = scopeNode.Parent()
	}
	if isFunction(scopeNode) {
		params := scopeNode.ChildByFieldName("parameters")
		if params != nil {
			for param := range children(params) {
				names := make(map[string]bool)
				f.tsAddPatternNames(param, names)
				for name := range names {
					if tsImplicitClaimHolderName(name) {
						holders[name] = true
					}
				}
			}
		}
		if single := scopeNode.ChildByFieldName("parameter"); single != nil {
			names := make(map[string]bool)
			f.tsAddPatternNames(single, names)
			for name := range names {
				if tsImplicitClaimHolderName(name) {
					holders[name] = true
				}
			}
		}
	}
	f.tsSubtree(root, func(n *sitter.Node) bool {
		switch kind(n) {
		case "variable_declarator":
			name, value := n.ChildByFieldName("name"), n.ChildByFieldName("value")
			if name != nil && value != nil && f.tsRHSProducesClaims(value, holders, env, 0) {
				f.tsAddPatternNames(name, holders)
			}
		case "assignment_expression":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if left != nil && right != nil && f.tsRHSProducesClaims(right, holders, env, 0) {
				f.tsAddPatternNames(left, holders)
			}
		}
		return false
	})
	return holders
}

func (f *sourceFile) tsConfiguredAudienceValue(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.tsUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if f.tsExprFieldAccess(n, tsAudienceKeySet, holders, env, 0) {
		return false
	}
	switch kind(n) {
	case "number", "true", "false", "null", "undefined":
		return false
	case "string":
		lit := f.literal(n)
		return lit != nil && strings.TrimSpace(*lit) != ""
	case "template_string":
		if lit := f.literal(n); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		raw := strings.TrimSpace(f.text(n))
		return raw != "" && raw != "``"
	case "identifier":
		if holders[f.text(n)] {
			return false
		}
		if resolved := f.tsConstNode(n, env); resolved != nil && resolved.Id() != n.Id() {
			return f.tsConfiguredAudienceValue(resolved, holders, env, depth+1)
		}
		return true
	case "unary_expression":
		return false
	case "binary_expression":
		if f.text(n.ChildByFieldName("operator")) == "+" {
			return f.tsConfiguredAudienceValue(n.ChildByFieldName("left"), holders, env, depth+1) &&
				f.tsConfiguredAudienceValue(n.ChildByFieldName("right"), holders, env, depth+1)
		}
		return false
	case "member_expression", "subscript_expression":
		return !f.tsExprRootedInClaimSource(n, holders, env, 0)
	case "call_expression":
		if f.tsJWTKind(n, env) != "" || f.tsProducesClaims(n, env, 0) {
			return false
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		return kind(fn) == "member_expression" && f.tsIsConfigLikeExpr(fn.ChildByFieldName("object"))
	case "array":
		count := 0
		for range children(n) {
			count++
		}
		return count > 0
	}
	return false
}

func (f *sourceFile) tsSubtreeHasFieldAccess(root *sitter.Node, keys map[string]bool, holders map[string]bool, env *scope) bool {
	found := false
	f.tsSubtree(root, func(n *sitter.Node) bool {
		if f.tsExprFieldAccess(n, keys, holders, env, 0) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) tsBodyChecksAudienceWithHolders(root *sitter.Node, holders map[string]bool, env *scope) bool {
	if root == nil {
		return false
	}
	checked := false
	f.tsSubtree(root, func(n *sitter.Node) bool {
		switch kind(n) {
		case "binary_expression":
			op := f.text(n.ChildByFieldName("operator"))
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			switch op {
			case "===", "!==", "==", "!=":
				if f.tsExprFieldAccess(left, tsAudienceKeySet, holders, env, 0) &&
					f.tsConfiguredAudienceValue(right, holders, env, 0) {
					checked = true
					return true
				}
				if f.tsExprFieldAccess(right, tsAudienceKeySet, holders, env, 0) &&
					f.tsConfiguredAudienceValue(left, holders, env, 0) {
					checked = true
					return true
				}
			case "in":
				if f.tsExprFieldAccess(left, tsAudienceKeySet, holders, env, 0) &&
					f.tsConfiguredAudienceValue(right, holders, env, 0) {
					checked = true
					return true
				}
			}
		case "call_expression":
			if f.tsCallHasAudienceOption(n, env) {
				checked = true
				return true
			}
			fn := unwrapExpr(n.ChildByFieldName("function"))
			if kind(fn) == "member_expression" {
				prop := f.text(fn.ChildByFieldName("property"))
				if prop == "includes" || prop == "has" {
					receiver := fn.ChildByFieldName("object")
					if !f.tsExprFieldAccess(receiver, tsAudienceKeySet, holders, env, 0) &&
						f.tsConfiguredAudienceValue(receiver, holders, env, 0) {
						for arg := range children(n.ChildByFieldName("arguments")) {
							if f.tsExprFieldAccess(arg, tsAudienceKeySet, holders, env, 0) {
								checked = true
								return true
							}
						}
					}
				}
			}
		}
		return false
	})
	return checked
}

func (f *sourceFile) tsBodyChecksAudience(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	return f.tsBodyChecksAudienceWithHolders(root, f.tsCollectClaimHolders(root, env), env)
}

func (f *sourceFile) tsBodyHasIntrospectionCall(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	found := false
	f.tsSubtree(root, func(n *sitter.Node) bool {
		if kind(n) != "call_expression" {
			return false
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if fn != nil && strings.Contains(strings.ToLower(f.tsResolvedName(fn, env)), "introspect") {
			found = true
			return true
		}
		for arg := range children(n.ChildByFieldName("arguments")) {
			if strings.Contains(strings.ToLower(f.text(arg)), "introspect") {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) tsBodyHasActiveGuard(root *sitter.Node, holders map[string]bool, env *scope) bool {
	if root == nil {
		return false
	}
	guard := false
	f.tsSubtree(root, func(n *sitter.Node) bool {
		switch kind(n) {
		case "if_statement", "ternary_expression", "while_statement", "do_statement":
			if cond := n.ChildByFieldName("condition"); cond != nil && f.tsSubtreeHasFieldAccess(cond, tsActiveKeySet, holders, env) {
				guard = true
				return true
			}
		case "binary_expression":
			switch f.text(n.ChildByFieldName("operator")) {
			case "===", "!==", "==", "!=", "<", ">", "<=", ">=", "&&", "||":
				if f.tsExprFieldAccess(n.ChildByFieldName("left"), tsActiveKeySet, holders, env, 0) ||
					f.tsExprFieldAccess(n.ChildByFieldName("right"), tsActiveKeySet, holders, env, 0) {
					guard = true
					return true
				}
			}
		}
		return false
	})
	return guard
}

func (f *sourceFile) tsBodyIntrospectsAndChecks(root *sitter.Node, env *scope) bool {
	if root == nil || !f.tsBodyHasIntrospectionCall(root, env) {
		return false
	}
	holders := f.tsCollectClaimHolders(root, env)
	if !f.tsBodyHasActiveGuard(root, holders, env) {
		return false
	}
	return f.tsBodyChecksAudienceWithHolders(root, holders, env)
}

func (f *sourceFile) tsEnclosingFunction(n *sitter.Node) *sitter.Node {
	for p := n; p != nil; p = p.Parent() {
		if isFunction(p) {
			return p
		}
	}
	return nil
}

func (f *sourceFile) tsEnclosingScopeChecksAudience(n *sitter.Node, env *scope) bool {
	scopeNode := f.tsEnclosingFunction(n)
	if scopeNode == nil {
		scopeNode = f.rootNode
	}
	return f.tsBodyChecksAudience(scopeNode, env) || f.tsBodyIntrospectsAndChecks(scopeNode, env)
}

func (f *sourceFile) tsMarkJWTReported(n *sitter.Node) {
	if f.tsReportedJWTFns == nil {
		f.tsReportedJWTFns = make(map[uintptr]bool)
	}
	for p := n; p != nil; p = p.Parent() {
		if isFunction(p) {
			f.tsReportedJWTFns[p.Id()] = true
		}
	}
}

func (f *sourceFile) inspectTSJWTCall(n *sitter.Node, env *scope) {
	kindName := f.tsJWTKind(n, env)
	if kindName == "" {
		return
	}
	args := n.ChildByFieldName("arguments")
	var optIndex int
	switch kindName {
	case "jwtVerify", "verify":
		optIndex = 2
	case "decode":
		optIndex = 1
	}
	optionArg := nth(args, optIndex)
	hasAudience := false
	if optionArg != nil {
		resolved := f.tsConstNode(optionArg, env)
		if resolved != nil && kind(unwrapExpr(resolved)) == "object" {
			if f.tsObjectNodeHasAudienceOption(resolved, env, 0) {
				hasAudience = true
			} else {
				opts := f.object(resolved)
				if !opts.complete {
					return
				}
			}
		} else if kind(unwrapExpr(resolved)) == "identifier" {
			// Unknown external options object: do not guess its keys.
			return
		}
	}
	if hasAudience {
		return
	}
	if f.tsEnclosingScopeChecksAudience(n, env) {
		return
	}
	label := "jwt." + kindName
	if kindName == "jwtVerify" {
		label = "jwtVerify"
	}
	before := len(f.result.OAuthConfigIssues)
	f.recordOAuthIssue(ruleOAuthMissingAudience, "oauth_missing_audience", n,
		label+" omits an audience binding for the MCP resource server.", label)
	if len(f.result.OAuthConfigIssues) > before {
		f.tsMarkJWTReported(n)
	}
}

func (f *sourceFile) tsResolverChecksAudience(node *sitter.Node, env *scope, depth int) bool {
	if node == nil || depth > 3 {
		return false
	}
	resolved := f.tsConstNode(node, env)
	if resolved == nil {
		return false
	}
	resolved = unwrapExpr(resolved)
	if isFunction(resolved) {
		body := resolved.ChildByFieldName("body")
		if body == nil {
			body = resolved
		}
		return f.tsBodyChecksAudience(body, env) || f.tsBodyIntrospectsAndChecks(body, env)
	}
	if kind(resolved) == "object" {
		opts := f.object(resolved)
		for _, key := range []string{"verifyAccessToken", "verifyToken", "verify"} {
			if fn := opts.values[key]; fn != nil && f.tsResolverChecksAudience(fn, env, depth+1) {
				return true
			}
		}
		return false
	}
	if kind(resolved) == "identifier" {
		b := f.reference(resolved, env)
		if b.handler != nil && f.tsResolverChecksAudience(b.handler, env, depth+1) {
			return true
		}
		if b.constant != nil && f.tsResolverChecksAudience(b.constant, env, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) tsBearerCalleeRecognized(fn *sitter.Node, env *scope, fnRef binding) bool {
	if kind(fn) == "member_expression" {
		obj := unwrapExpr(fn.ChildByFieldName("object"))
		ref := f.reference(obj, env)
		if ref.qualified != "" {
			lower := strings.ToLower(ref.qualified)
			return strings.Contains(lower, "modelcontextprotocol") || strings.Contains(lower, "mcp") || strings.Contains(lower, "fastmcp")
		}
		if ref.importedName != "" && ref.ref.file == "" && ref.handler == nil && ref.ref.name == "" {
			return false
		}
		return true
	}
	if fnRef.handler != nil || fnRef.ref.file != "" {
		return true
	}
	if fnRef.qualified != "" {
		lower := strings.ToLower(fnRef.qualified)
		return strings.Contains(lower, "modelcontextprotocol") || strings.Contains(lower, "mcp") || strings.Contains(lower, "fastmcp")
	}
	return fnRef.importedName == ""
}

func (f *sourceFile) inspectTSBearerCall(n *sitter.Node, env *scope, fnRef binding) {
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if fn == nil {
		return
	}
	name := ""
	switch kind(fn) {
	case "identifier":
		name = f.text(fn)
		if ref := f.reference(fn, env); ref.importedName != "" {
			name = ref.importedName
		} else if ref.ref.name != "" && ref.ref.name != "*" && ref.ref.name != "default" {
			name = ref.ref.name
		}
	case "member_expression":
		name = f.text(fn.ChildByFieldName("property"))
	}
	if name == "" && fnRef.importedName != "" {
		name = fnRef.importedName
	}
	if name != "requireBearerAuth" && name != "verifyBearerToken" {
		return
	}
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	present := false
	knownObject := false
	hasKnownOption := false
	var verifier *sitter.Node
	for arg := range children(args) {
		resolved := f.tsConstNode(arg, env)
		if resolved == nil {
			continue
		}
		resolved = unwrapExpr(resolved)
		if kind(resolved) == "object" {
			opts := f.object(resolved)
			if !opts.complete {
				return
			}
			knownObject = true
			if len(opts.values) > 0 {
				hasKnownOption = true
			}
			if f.tsObjectHasAudienceOption(opts, env) {
				present = true
			}
			if v := opts.values["verifier"]; v != nil && verifier == nil {
				verifier = v
			}
		}
	}
	if name == "requireBearerAuth" {
		if !knownObject {
			return
		}
		if !f.tsBearerCalleeRecognized(fn, env, fnRef) && !hasKnownOption {
			return
		}
	}
	if present {
		return
	}
	if f.tsEnclosingScopeChecksAudience(n, env) {
		return
	}
	if verifier != nil && f.tsResolverChecksAudience(verifier, env, 0) {
		return
	}
	f.recordOAuthIssue(ruleOAuthMissingAudience, "oauth_missing_audience", n,
		name+" omits expectedResource/resourceMetadataUrl audience binding for the MCP resource server.",
		name)
}

func (f *sourceFile) tsNameAuthFunction(fn *sitter.Node, name string) {
	if fn == nil || name == "" {
		return
	}
	if f.tsAuthFnNames == nil {
		f.tsAuthFnNames = make(map[uintptr]string)
	}
	f.tsAuthFnNames[fn.Id()] = name
}

func (f *sourceFile) tsAuthFunctionName(fn *sitter.Node) string {
	if fn == nil {
		return ""
	}
	if name := fn.ChildByFieldName("name"); name != nil && name.IsNamed() {
		if text := f.text(name); text != "" {
			return text
		}
	}
	return f.tsAuthFnNames[fn.Id()]
}

func (f *sourceFile) tsVerifyAccessTokenDelegatesOrStaticSecret(body *sitter.Node, env *scope) bool {
	if body == nil {
		return false
	}
	delegates := false
	hasTimingSafe := false
	hasJWTOrIntrospect := f.tsBodyHasIntrospectionCall(body, env)
	f.tsSubtree(body, func(n *sitter.Node) bool {
		if kind(n) != "call_expression" {
			return false
		}
		if f.tsJWTKind(n, env) != "" {
			hasJWTOrIntrospect = true
			return false
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" {
			prop := f.text(fn.ChildByFieldName("property"))
			if prop == "verifyAccessToken" || prop == "verifyToken" {
				delegates = true
				return true
			}
			if prop == "timingSafeEqual" {
				hasTimingSafe = true
			}
		} else if kind(fn) == "identifier" && f.text(fn) == "timingSafeEqual" {
			hasTimingSafe = true
		}
		return false
	})
	return delegates || (hasTimingSafe && !hasJWTOrIntrospect)
}

func (f *sourceFile) inspectTSVerifyAccessTokenFunction(fn *sitter.Node, env *scope) {
	if fn == nil || f.tsAuthFunctionName(fn) != "verifyAccessToken" {
		return
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return
	}
	if f.tsReportedJWTFns != nil && f.tsReportedJWTFns[fn.Id()] {
		return
	}
	if f.tsVerifyAccessTokenDelegatesOrStaticSecret(body, env) {
		return
	}
	if f.tsBodyChecksAudience(body, env) || f.tsBodyIntrospectsAndChecks(body, env) {
		return
	}
	locNode := fn.ChildByFieldName("name")
	if locNode == nil {
		locNode = fn
	}
	f.recordOAuthIssue(ruleOAuthMissingAudience, "oauth_missing_audience", locNode,
		"verifyAccessToken implementation omits aud, resource, or client_id validation.", "verifyAccessToken")
}
