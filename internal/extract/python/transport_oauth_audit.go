package python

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
	if !f.allowExpansion(128 + len(detail) + len(excerpt)) {
		return
	}
	for _, existing := range f.transportAuthIssues {
		if existing.RuleID == ruleID && existing.Trigger == trigger && existing.Location == loc {
			return
		}
	}
	f.transportAuthIssues = append(f.transportAuthIssues, model.OAuthIssue{
		Lang:               model.LangPython,
		RuleID:             ruleID,
		Trigger:            trigger,
		Location:           loc,
		Detail:             detail,
		Excerpt:            excerpt,
		RequiresOAuthScope: false,
	})
}

func (f *sourceFile) pythonSubtree(root *sitter.Node, visit func(*sitter.Node) bool) {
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

func (f *sourceFile) isPyEnvLookupCall(n *sitter.Node, env *scope) (*sitter.Node, bool) {
	if n == nil || n.Kind() != "call" {
		return nil, false
	}
	fn := n.ChildByFieldName("function")
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return nil, false
	}
	resolved := env.resolve(f.text(fn))
	raw := f.text(fn)
	switch resolved {
	case "os.getenv", "os.environ.get":
		return n.ChildByFieldName("arguments"), true
	}
	switch raw {
	case "os.getenv", "os.environ.get":
		return n.ChildByFieldName("arguments"), true
	}
	if strings.HasSuffix(resolved, ".getenv") || strings.HasSuffix(resolved, ".environ.get") {
		return n.ChildByFieldName("arguments"), true
	}
	if strings.HasSuffix(raw, ".getenv") || strings.HasSuffix(raw, ".environ.get") {
		return n.ChildByFieldName("arguments"), true
	}
	return nil, false
}

func (f *sourceFile) pyEnvLookupHasEmptyDefault(args *sitter.Node, env *scope) bool {
	if args == nil {
		return true
	}
	defArg := f.keyword(args, "default")
	if defArg == nil {
		second := nthChild(args, 1)
		if second != nil && second.Kind() != "keyword_argument" && second.Kind() != "list_splat" && second.Kind() != "dictionary_splat" {
			defArg = second
		}
	}
	if defArg == nil {
		return true
	}
	defArg = unwrapPyExpr(defArg)
	if defArg == nil {
		return true
	}
	switch defArg.Kind() {
	case "none":
		return true
	case "string", "concatenated_string":
		lit := f.metadataLiteral(defArg, env)
		return lit == nil || *lit == ""
	}
	return false
}

// pyEmptyEnvSecret reports whether an expression originates from an
// environment lookup whose missing-value fallback is empty or absent.
func (f *sourceFile) pyEmptyEnvSecret(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 12 || env == nil {
		return false
	}
	n = unwrapPyExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return env.lookup(f.text(n)).emptyEnvSecret
	case "call":
		if args, ok := f.isPyEnvLookupCall(n, env); ok {
			return f.pyEnvLookupHasEmptyDefault(args, env)
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "identifier" {
			switch f.text(fn) {
			case "str", "bytes", "bool":
				return f.pyEmptyEnvSecret(firstChild(n.ChildByFieldName("arguments")), env, depth+1)
			}
		}
		// A formatted/concatenated string or transform wrapping an env lookup.
		for arg := range children(n.ChildByFieldName("arguments")) {
			if arg.Kind() == "keyword_argument" {
				arg = arg.ChildByFieldName("value")
			}
			if f.pyEmptyEnvSecret(arg, env, depth+1) {
				return true
			}
		}
		return false
	case "boolean_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || op.Kind() != "or" {
			return false
		}
		return f.pyEmptyEnvSecret(n.ChildByFieldName("left"), env, depth+1) ||
			f.pyEmptyEnvSecret(n.ChildByFieldName("right"), env, depth+1)
	case "binary_operator":
		return f.pyEmptyEnvSecret(n.ChildByFieldName("left"), env, depth+1) ||
			f.pyEmptyEnvSecret(n.ChildByFieldName("right"), env, depth+1)
	case "string", "concatenated_string", "interpolation":
		for child := range children(n) {
			if child.Kind() == "interpolation" || child.Kind() == "expression" || child.Kind() == "call" ||
				child.Kind() == "identifier" || child.Kind() == "attribute" || child.Kind() == "binary_operator" ||
				child.Kind() == "boolean_operator" || child.Kind() == "concatenated_string" || child.Kind() == "string" {
				if f.pyEmptyEnvSecret(child, env, depth+1) {
					return true
				}
			}
		}
		// An interpolation may wrap its expression in an unnamed child; scan all
		// named children through the interpolation node.
		for child := range children(n) {
			if child.Kind() == "interpolation" {
				for inner := range children(child) {
					if f.pyEmptyEnvSecret(inner, env, depth+1) {
						return true
					}
				}
			}
		}
		return false
	case "conditional_expression":
		return f.pyEmptyEnvSecret(nthChild(n, 0), env, depth+1) ||
			f.pyEmptyEnvSecret(nthChild(n, 2), env, depth+1)
	}
	return false
}

func (f *sourceFile) pySameSecretExpr(a, b *sitter.Node, env *scope) bool {
	a, b = unwrapPyExpr(a), unwrapPyExpr(b)
	if a == nil || b == nil {
		return false
	}
	if strings.TrimSpace(f.text(a)) == strings.TrimSpace(f.text(b)) {
		return true
	}
	if a.Kind() == "identifier" && b.Kind() == "identifier" {
		ab, bb := env.lookup(f.text(a)), env.lookup(f.text(b))
		return ab.emptyEnvSecret && bb.emptyEnvSecret && f.text(a) == f.text(b)
	}
	return false
}

func (f *sourceFile) pyConditionGuardsEmptySecret(cond, weak *sitter.Node, env *scope) bool {
	cond = unwrapPyExpr(cond)
	if cond == nil || weak == nil {
		return false
	}
	switch cond.Kind() {
	case "not_operator":
		return f.pySameSecretExpr(firstChild(cond), weak, env)
	case "comparison_operator":
		op := cond.ChildByFieldName("operators")
		left, right := firstChild(cond), nthChild(cond, 1)
		if op == nil || left == nil || right == nil || nthChild(cond, 2) != nil {
			return false
		}
		opKind := op.Kind()
		if opKind != "==" && opKind != "is" {
			return false
		}
		if f.pySameSecretExpr(left, weak, env) {
			return f.isAbsentAuthLiteral(right)
		}
		if f.pySameSecretExpr(right, weak, env) {
			return f.isAbsentAuthLiteral(left)
		}
	case "boolean_operator":
		op := cond.ChildByFieldName("operator")
		if op == nil || op.Kind() != "or" {
			return false
		}
		return f.pyConditionGuardsEmptySecret(cond.ChildByFieldName("left"), weak, env) ||
			f.pyConditionGuardsEmptySecret(cond.ChildByFieldName("right"), weak, env)
	}
	return false
}

func (f *sourceFile) pyBlockRejectsEmptySecret(block *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	for stmt := range children(block) {
		switch stmt.Kind() {
		case "raise_statement":
			return true
		case "return_statement":
			if f.rejectsReturnStmt(stmt, env) {
				return true
			}
			if first := firstChild(stmt); first != nil && first.Kind() == "false" {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pyEnclosingIfCondition(anchor *sitter.Node) (*sitter.Node, *sitter.Node) {
	if anchor == nil {
		return nil, nil
	}
	start, end := anchor.StartByte(), anchor.EndByte()
	for child, p := anchor, anchor.Parent(); p != nil; child, p = p, p.Parent() {
		switch p.Kind() {
		case "if_statement", "elif_clause":
			cond := p.ChildByFieldName("condition")
			if cond != nil && start >= cond.StartByte() && end <= cond.EndByte() {
				return cond, p.ChildByFieldName("consequence")
			}
			return nil, nil
		case "function_definition", "class_definition", "lambda":
			return nil, nil
		}
		_ = child
	}
	return nil, nil
}

func (f *sourceFile) pyWeakSecretCandidates(weak *sitter.Node, env *scope) []*sitter.Node {
	if weak == nil {
		return nil
	}
	candidates := []*sitter.Node{weak}
	appendWeak := func(root *sitter.Node) {
		if root == nil {
			return
		}
		f.pythonSubtree(root, func(cur *sitter.Node) bool {
			if cur.Kind() == "identifier" && cur.Id() != weak.Id() && env.lookup(f.text(cur)).emptyEnvSecret {
				for _, existing := range candidates {
					if existing.Id() == cur.Id() {
						return false
					}
				}
				candidates = append(candidates, cur)
			}
			return false
		})
	}
	appendWeak(weak)
	if weak.Kind() == "identifier" {
		appendWeak(env.lookup(f.text(weak)).emptyEnvSecretNode)
	}
	return candidates
}

func (f *sourceFile) pyWeakConditionGuarded(cond, weak *sitter.Node, env *scope) bool {
	for _, candidate := range f.pyWeakSecretCandidates(weak, env) {
		if f.pyConditionGuardsEmptySecret(cond, candidate, env) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyWeakSecretGuarded(anchor, weak *sitter.Node, env *scope) bool {
	if anchor == nil || weak == nil {
		return false
	}
	candidates := f.pyWeakSecretCandidates(weak, env)
	if cond, consequence := f.pyEnclosingIfCondition(anchor); cond != nil {
		rejects := f.pyBlockRejectsEmptySecret(consequence, env)
		if rejects {
			for _, candidate := range candidates {
				if f.pyConditionGuardsEmptySecret(cond, candidate, env) {
					return true
				}
			}
		}
	}
	// Walk up enclosing blocks and check preceding fail-closed guards.
	stmt := anchor
	for parent := anchor.Parent(); parent != nil; stmt, parent = parent, parent.Parent() {
		if parent.Kind() != "block" && parent.Kind() != "module" {
			continue
		}
		if stmt.Parent() == nil {
			break
		}
		steps := 0
		for prev := stmt.PrevNamedSibling(); prev != nil && steps < 32; prev, steps = prev.PrevNamedSibling(), steps+1 {
			if prev.Kind() == "comment" {
				continue
			}
			if prev.Kind() != "if_statement" {
				continue
			}
			cond := prev.ChildByFieldName("condition")
			rejects := f.pyBlockRejectsEmptySecret(prev.ChildByFieldName("consequence"), env)
			if !rejects {
				continue
			}
			for _, candidate := range candidates {
				if f.pyConditionGuardsEmptySecret(cond, candidate, env) {
					return true
				}
			}
		}
		if parent.Kind() == "module" {
			break
		}
	}
	return false
}

// pyWeakUnguardedEnvSecret reports whether expr is an empty-default environment
// secret that is not protected by an unconditional fail-closed non-empty guard.
func (f *sourceFile) pyWeakUnguardedEnvSecret(expr, anchor *sitter.Node, env *scope) bool {
	if !f.pyEmptyEnvSecret(expr, env, 0) {
		return false
	}
	return !f.pyWeakSecretGuarded(anchor, expr, env)
}

func (f *sourceFile) pyWeakSecretNodeIn(n *sitter.Node, env *scope) *sitter.Node {
	if n == nil || env == nil {
		return nil
	}
	var found *sitter.Node
	f.pythonSubtree(n, func(cur *sitter.Node) bool {
		if cur.Kind() == "identifier" && env.lookup(f.text(cur)).emptyEnvSecret {
			found = cur
			return true
		}
		if cur.Kind() == "call" {
			if args, ok := f.isPyEnvLookupCall(cur, env); ok && f.pyEnvLookupHasEmptyDefault(args, env) {
				found = cur
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) pyNodeMentionsWeak(n, weak *sitter.Node, env *scope) bool {
	if n == nil || weak == nil {
		return false
	}
	target := strings.TrimSpace(f.text(weak))
	found := false
	f.pythonSubtree(n, func(cur *sitter.Node) bool {
		if cur.Id() == weak.Id() || strings.TrimSpace(f.text(cur)) == target || f.pySameSecretExpr(cur, weak, env) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) pyNodeMentionsHeader(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	found := false
	f.pythonSubtree(n, func(cur *sitter.Node) bool {
		if f.headerName(cur, env) != "" {
			found = true
			return true
		}
		if cur.Kind() == "identifier" && env.lookup(f.text(cur)).header != "" {
			found = true
			return true
		}
		if cur.Kind() == "attribute" {
			switch strings.ToLower(f.text(cur.ChildByFieldName("attribute"))) {
			case "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token":
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) pyConditionHasAuthComparison(cond, weak *sitter.Node, env *scope) bool {
	if cond == nil || weak == nil {
		return false
	}
	hasAuthComparison := false
	f.pythonSubtree(cond, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "comparison_operator":
			for operand := range children(n) {
				if f.pyNodeMentionsWeak(operand, weak, env) || f.pyNodeMentionsHeader(operand, env) {
					hasAuthComparison = true
					return true
				}
			}
		case "call":
			fn := n.ChildByFieldName("function")
			if fn != nil {
				resolved := env.resolve(f.text(fn))
				if resolved == "" {
					resolved = f.text(fn)
				}
				lower := strings.ToLower(resolved)
				if strings.Contains(lower, "compare") || strings.Contains(lower, "equal") || pyAuthCallName(resolved) {
					for arg := range children(n.ChildByFieldName("arguments")) {
						if f.pyNodeMentionsWeak(arg, weak, env) || f.pyNodeMentionsHeader(arg, env) {
							hasAuthComparison = true
							return true
						}
					}
				}
			}
		}
		return false
	})
	return hasAuthComparison
}

func (f *sourceFile) pyConditionFalsyWeakSecret(cond *sitter.Node, env *scope) *sitter.Node {
	cond = unwrapPyExpr(cond)
	if cond == nil {
		return nil
	}
	switch cond.Kind() {
	case "not_operator":
		inner := unwrapPyExpr(firstChild(cond))
		if inner != nil && f.pyEmptyEnvSecret(inner, env, 0) {
			return inner
		}
	case "comparison_operator":
		op := cond.ChildByFieldName("operators")
		left, right := firstChild(cond), nthChild(cond, 1)
		if op == nil || left == nil || right == nil || nthChild(cond, 2) != nil {
			return nil
		}
		if op.Kind() != "==" && op.Kind() != "is" {
			return nil
		}
		if f.isAbsentAuthLiteral(right) && f.pyEmptyEnvSecret(left, env, 0) {
			return unwrapPyExpr(left)
		}
		if f.isAbsentAuthLiteral(left) && f.pyEmptyEnvSecret(right, env, 0) {
			return unwrapPyExpr(right)
		}
	}
	return nil
}

func (f *sourceFile) pyBlockFailOpenAllows(block *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	failOpen := false
	f.pythonSubtree(block, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "return_statement":
			child := unwrapPyExpr(firstChild(n))
			if child != nil && child.Kind() == "true" {
				failOpen = true
				return true
			}
		case "call":
			fn := n.ChildByFieldName("function")
			if fn != nil {
				text := f.text(fn)
				if idx := strings.LastIndexByte(text, '.'); idx >= 0 {
					text = text[idx+1:]
				}
				if text == "call_next" || text == "next" {
					failOpen = true
					return true
				}
			}
		}
		return false
	})
	return failOpen
}

func (f *sourceFile) inspectPyFailOpenGuard(ifStmt *sitter.Node, env *scope) {
	if ifStmt == nil || ifStmt.Kind() != "if_statement" {
		return
	}
	cond := ifStmt.ChildByFieldName("condition")
	consequence := ifStmt.ChildByFieldName("consequence")
	if cond == nil || consequence == nil {
		return
	}
	// if not secret: return True / call_next()
	if weak := f.pyConditionFalsyWeakSecret(cond, env); weak != nil && f.pyBlockFailOpenAllows(consequence, env) {
		f.recordTransportAuthIssue(ruleAuthFailOpenSecret, "auth_fail_open_secret", ifStmt,
			"Environment secret defaults to an empty value and a fail-open guard permits requests when it is unset.",
			strings.TrimSpace(f.text(weak)))
		return
	}
	// if secret and ... / mismatch check: reject branch is skipped when the
	// secret falls back to empty, unless a non-empty guard protects it.
	if !f.pyBlockRejectsEmptySecret(consequence, env) {
		return
	}
	weak := f.pyWeakSecretNodeIn(cond, env)
	if weak == nil || !f.pyConditionHasAuthComparison(cond, weak, env) {
		return
	}
	if f.pyWeakConditionGuarded(cond, weak, env) || f.pyWeakSecretGuarded(ifStmt, weak, env) {
		return
	}
	f.recordTransportAuthIssue(ruleAuthFailOpenSecret, "auth_fail_open_secret", ifStmt,
		"Environment secret defaults to an empty value and an auth rejection branch is bypassed when it is unset.",
		strings.TrimSpace(f.text(weak)))
}

func pyAuthKey(key string) bool {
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

func (f *sourceFile) pyIsRequestIdentifier(n *sitter.Node, env *scope) bool {
	n = unwrapPyExpr(n)
	if n == nil || env == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		lower := strings.ToLower(f.text(n))
		if lower == "request" || lower == "req" {
			return true
		}
		b := env.lookup(f.text(n))
		return b.parameter && (strings.Contains(lower, "request") || strings.HasSuffix(lower, "req"))
	case "attribute":
		attr := strings.ToLower(f.text(n.ChildByFieldName("attribute")))
		if attr != "request" && attr != "req" {
			return false
		}
		obj := unwrapPyExpr(n.ChildByFieldName("object"))
		if obj == nil || obj.Kind() != "identifier" {
			return false
		}
		switch strings.ToLower(f.text(obj)) {
		case "self", "ctx", "context":
			return true
		}
	}
	return false
}

func (f *sourceFile) isPyQueryParamsExpr(n *sitter.Node, env *scope) bool {
	n = unwrapPyExpr(n)
	if n == nil || env == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return env.lookup(f.text(n)).queryParamsAlias
	case "attribute":
		switch f.text(n.ChildByFieldName("attribute")) {
		case "query_params", "args":
			return f.pyIsRequestIdentifier(n.ChildByFieldName("object"), env)
		}
	}
	return false
}

// pyQueryTokenExpr recognizes query-string token extraction expressions.
func (f *sourceFile) pyQueryTokenExpr(n *sitter.Node, env *scope, depth int) (string, *sitter.Node) {
	if n == nil || depth > 8 || env == nil {
		return "", nil
	}
	n = unwrapPyExpr(n)
	if n == nil {
		return "", nil
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "get" {
			base := fn.ChildByFieldName("object")
			if f.isPyQueryParamsExpr(base, env) {
				args := n.ChildByFieldName("arguments")
				keyNode := firstChild(args)
				if keyNode != nil && keyNode.Kind() == "keyword_argument" {
					keyNode = keyNode.ChildByFieldName("value")
				}
				if keyNode != nil {
					if key := f.metadataLiteral(keyNode, env); key != nil && pyAuthKey(*key) {
						return strings.ToLower(strings.TrimSpace(*key)), n
					}
				}
			}
		}
		if fn != nil && fn.Kind() == "identifier" {
			switch f.text(fn) {
			case "str", "bytes":
				return f.pyQueryTokenExpr(firstChild(n.ChildByFieldName("arguments")), env, depth+1)
			}
		}
	case "subscript":
		base := n.ChildByFieldName("value")
		if f.isPyQueryParamsExpr(base, env) {
			keyNode := n.ChildByFieldName("subscript")
			if key := f.metadataLiteral(keyNode, env); key != nil && pyAuthKey(*key) {
				return strings.ToLower(strings.TrimSpace(*key)), n
			}
		}
	case "attribute":
		if attr := n.ChildByFieldName("attribute"); attr != nil && pyAuthKey(f.text(attr)) && f.isPyQueryParamsExpr(n.ChildByFieldName("object"), env) {
			return strings.ToLower(strings.TrimSpace(f.text(attr))), n
		}
	case "binary_operator":
		if key, loc := f.pyQueryTokenExpr(n.ChildByFieldName("left"), env, depth+1); loc != nil {
			return key, loc
		}
		return f.pyQueryTokenExpr(n.ChildByFieldName("right"), env, depth+1)
	}
	return "", nil
}

func pyAuthCallName(name string) bool {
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

func pyReturnAuthName(name string) bool {
	name = strings.ToLower(name)
	for _, marker := range []string{"auth", "verify", "valid", "check", "credential", "bearer", "login"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyHeaderNameFromExpr(n *sitter.Node, env *scope) string {
	n = unwrapPyExpr(n)
	if n == nil {
		return ""
	}
	key := ""
	switch n.Kind() {
	case "string", "concatenated_string":
		if lit := f.metadataLiteral(n, env); lit != nil {
			key = *lit
		}
	case "subscript":
		if lit := f.metadataLiteral(n.ChildByFieldName("subscript"), env); lit != nil {
			key = *lit
		}
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "authorization", "x-api-key", "api-key", "x-auth-token", "auth-token", "x-access-token":
		return lower
	}
	return ""
}

func (f *sourceFile) pyAuthUseContext(node *sitter.Node, env *scope) bool {
	cur := node
	for depth := 0; cur != nil && depth < 24; depth++ {
		parent := cur.Parent()
		if parent == nil {
			return false
		}
		switch parent.Kind() {
		case "parenthesized_expression", "await", "unary_operator", "not_operator", "boolean_operator":
			cur = parent
			continue
		case "binary_operator", "list", "tuple", "set", "interpolation":
			cur = parent
			continue
		case "comparison_operator":
			return true
		case "argument_list":
			call := parent.Parent()
			if call == nil || call.Kind() != "call" {
				return false
			}
			fn := call.ChildByFieldName("function")
			if fn == nil {
				return false
			}
			resolved := env.resolve(f.text(fn))
			if resolved == "" {
				resolved = f.text(fn)
			}
			if pyAuthCallName(resolved) {
				return true
			}
			// Header setters such as response.headers.append("Authorization", token).
			if fn.Kind() == "attribute" {
				method := f.text(fn.ChildByFieldName("attribute"))
				if method == "setHeader" || method == "append" || method == "add" || method == "set" {
					args := call.ChildByFieldName("arguments")
					if f.pyHeaderNameFromExpr(firstChild(args), env) != "" {
						return true
					}
				}
				if method == "get" && f.isPyQueryParamsExpr(fn.ChildByFieldName("object"), env) {
					return false
				}
			}
			return false
		case "keyword_argument":
			cur = parent
			continue
		case "if_statement", "elif_clause":
			cond := parent.ChildByFieldName("condition")
			return cond != nil && node.StartByte() >= cond.StartByte() && node.EndByte() <= cond.EndByte()
		case "return_statement":
			// Returning a token from an auth-named helper counts as an auth use.
			for anc := parent.Parent(); anc != nil; anc = anc.Parent() {
				if anc.Kind() == "function_definition" {
					name := f.text(anc.ChildByFieldName("name"))
					return pyReturnAuthName(name)
				}
			}
			return false
		case "assignment":
			left := parent.ChildByFieldName("left")
			if left != nil && f.pyHeaderNameFromExpr(left, env) != "" {
				return true
			}
			if left != nil && left.Kind() == "subscript" {
				base := f.text(left.ChildByFieldName("value"))
				if strings.Contains(strings.ToLower(base), "header") || strings.Contains(strings.ToLower(base), "request") {
					if f.pyHeaderNameFromExpr(left, env) != "" {
						return true
					}
				}
			}
			return false
		case "pair":
			keyNode := parent.ChildByFieldName("key")
			if keyNode != nil && f.pyHeaderNameFromExpr(keyNode, env) != "" {
				return true
			}
			return false
		case "call":
			// Wrapper calls like str(token) or token.strip() continue upward
			// only when the invocation is a known normalization wrapper.
			fn := parent.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" {
				if isAuthScalarTransform(f.text(fn.ChildByFieldName("attribute"))) {
					cur = parent
					continue
				}
			}
			return false
		case "expression_statement", "block", "function_definition", "class_definition", "module":
			return false
		default:
			cur = parent
		}
	}
	return false
}

func (f *sourceFile) inspectPyQueryTokenExtraction(n *sitter.Node, env *scope) {
	_, loc := f.pyQueryTokenExpr(n, env, 0)
	if loc == nil || loc.Id() != n.Id() {
		return
	}
	if !f.pyAuthUseContext(n, env) {
		return
	}
	key, _ := f.pyQueryTokenExpr(n, env, 0)
	f.recordTransportAuthIssue(ruleOAuthQueryToken, "oauth_query_token", n,
		"Authentication token is read from query parameter "+key+" and used for authorization.",
		strings.TrimSpace(f.text(n)))
}

func (f *sourceFile) inspectPyQueryTokenReference(n *sitter.Node, b binding, env *scope) {
	if b.queryTokenKey == "" || b.queryTokenLoc == nil {
		return
	}
	if !f.pyAuthUseContext(n, env) {
		return
	}
	f.recordTransportAuthIssueAt(ruleOAuthQueryToken, "oauth_query_token", *b.queryTokenLoc,
		"Authentication token is read from query parameter "+b.queryTokenKey+" and used for authorization.",
		b.queryTokenKey)
}

func (f *sourceFile) isPyJWTDecode(n *sitter.Node, fn *sitter.Node, env *scope) bool {
	if n == nil || fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return false
	}
	resolved := env.resolve(f.text(fn))
	raw := f.text(fn)
	for _, name := range []string{resolved, raw} {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			continue
		}
		if lower == "jwt.decode" || lower == "jose.jwt.decode" || strings.HasSuffix(lower, ".jwt.decode") {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyOptionsDisablesAudience(args *sitter.Node, env *scope) bool {
	if args == nil {
		return false
	}
	opts := f.keyword(args, "options")
	if opts == nil {
		// PyJWT's fourth positional argument is options.
		opts = nthChild(args, 3)
		if opts != nil && (opts.Kind() == "keyword_argument" || opts.Kind() == "list_splat" || opts.Kind() == "dictionary_splat") {
			opts = nil
		}
	}
	opts = unwrapPyExpr(opts)
	if opts == nil || opts.Kind() != "dictionary" {
		return false
	}
	for pair := range children(opts) {
		if pair.Kind() != "pair" {
			continue
		}
		keyNode := pair.ChildByFieldName("key")
		key := f.metadataLiteral(keyNode, env)
		if key == nil || *key != "verify_aud" {
			continue
		}
		val := unwrapPyExpr(pair.ChildByFieldName("value"))
		if val != nil && val.Kind() == "false" {
			return true
		}
	}
	return false
}

func pyConfigLikeText(text string) bool {
	lower := strings.ToLower(text)
	for _, token := range []string{"config", "setting", "environ", "environment", "env", "cfg", "option", "constant", "expected", "oauth", "issuer"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyIsConfigLikeBase(n *sitter.Node) bool {
	n = unwrapPyExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "attribute":
		return f.pyIsConfigLikeBase(n.ChildByFieldName("object")) || pyConfigLikeText(f.text(n))
	case "subscript":
		return f.pyIsConfigLikeBase(n.ChildByFieldName("value")) || pyConfigLikeText(f.text(n))
	case "call":
		return f.pyIsConfigLikeBase(n.ChildByFieldName("function")) || pyConfigLikeText(f.text(n))
	case "identifier":
		return pyConfigLikeText(f.text(n))
	}
	return pyConfigLikeText(f.text(n))
}

func (f *sourceFile) pyEnvReadNonEmpty(n *sitter.Node, env *scope) bool {
	if n == nil || !f.isEnvReadExpr(n, env) {
		return false
	}
	if n.Kind() != "call" {
		return true
	}
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return false
	}
	name := strings.ToLower(env.resolve(f.text(fn)))
	if name == "" {
		name = strings.ToLower(f.text(fn))
	}
	if !strings.HasSuffix(name, ".getenv") && !strings.HasSuffix(name, ".environ.get") {
		return true
	}
	args := n.ChildByFieldName("arguments")
	defArg := f.keyword(args, "default")
	if defArg == nil {
		second := nthChild(args, 1)
		if second != nil && second.Kind() != "keyword_argument" && second.Kind() != "list_splat" && second.Kind() != "dictionary_splat" {
			defArg = second
		}
	}
	if defArg == nil {
		return true
	}
	defArg = unwrapPyExpr(defArg)
	if defArg == nil {
		return false
	}
	switch defArg.Kind() {
	case "none", "true", "false", "integer", "float":
		return false
	case "string", "concatenated_string":
		lit := f.metadataLiteral(defArg, env)
		return lit != nil && strings.TrimSpace(*lit) != ""
	}
	return false
}

func (f *sourceFile) pyIsConfiguredEnvOrConfigValue(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || env == nil || depth > 8 {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if f.isEnvReadExpr(n, env) {
		return f.pyEnvReadNonEmpty(n, env)
	}
	switch n.Kind() {
	case "identifier":
		return env.lookup(f.text(n)).configuredValue
	case "attribute", "subscript":
		return f.pyIsConfigLikeBase(n)
	case "boolean_operator":
		op := n.ChildByFieldName("operator")
		if op != nil && op.Kind() == "or" {
			return f.pyIsConfiguredEnvOrConfigValue(n.ChildByFieldName("left"), env, depth+1) ||
				f.pyIsConfiguredEnvOrConfigValue(n.ChildByFieldName("right"), env, depth+1)
		}
	}
	return false
}

func pyConfiguredAudienceIdentifierName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{"aud", "audience", "resource", "client", "expected", "config", "env", "setting", "issuer", "server", "url", "uri", "claim", "token"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return name == strings.ToUpper(name) && name != strings.ToLower(name)
}

func (f *sourceFile) pyExprLooksLikeAudienceClaimRead(n *sitter.Node, env *scope) bool {
	if n == nil {
		return false
	}
	found := false
	f.pythonSubtree(n, func(cur *sitter.Node) bool {
		switch cur.Kind() {
		case "attribute":
			attr := strings.ToLower(strings.TrimSpace(f.text(cur.ChildByFieldName("attribute"))))
			if pyAudienceKeySet[attr] && !f.pyIsConfigLikeBase(cur.ChildByFieldName("object")) {
				found = true
				return true
			}
		case "subscript":
			key := f.metadataLiteral(cur.ChildByFieldName("subscript"), env)
			if key != nil && pyAudienceKeySet[strings.ToLower(strings.TrimSpace(*key))] &&
				!f.pyIsConfigLikeBase(cur.ChildByFieldName("value")) {
				found = true
				return true
			}
		case "call":
			fn := cur.ChildByFieldName("function")
			if fn == nil {
				return false
			}
			if fn.Kind() == "attribute" && strings.EqualFold(f.text(fn.ChildByFieldName("attribute")), "get") {
				key := f.metadataLiteral(firstChild(cur.ChildByFieldName("arguments")), env)
				if key != nil && pyAudienceKeySet[strings.ToLower(strings.TrimSpace(*key))] &&
					!f.pyIsConfigLikeBase(fn.ChildByFieldName("object")) {
					found = true
					return true
				}
			}
			if f.text(fn) == "getattr" {
				args := cur.ChildByFieldName("arguments")
				key := f.metadataLiteral(nthChild(args, 1), env)
				if key != nil && pyAudienceKeySet[strings.ToLower(strings.TrimSpace(*key))] &&
					!f.pyIsConfigLikeBase(nthChild(args, 0)) {
					found = true
					return true
				}
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) pyIdentifierConfiguredAudience(n *sitter.Node, env *scope) bool {
	if n == nil || env == nil {
		return false
	}
	name := f.text(n)
	if !env.isBound(name) {
		return pyConfiguredAudienceIdentifierName(name)
	}
	b := env.lookup(name)
	if b.constant != nil {
		return strings.TrimSpace(*b.constant) != ""
	}
	if b.constVal != nil {
		if lit := f.metadataLiteral(n, env); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		switch b.constVal.kind {
		case constExprImport, constExprMember, constExprEnumVal:
			return true
		}
		return false
	}
	if b.configuredValue {
		return true
	}
	if b.imported.file != "" {
		return true
	}
	if b.qualified != "" && b.qualified != serverInstance {
		return pyConfiguredAudienceIdentifierName(name)
	}
	return false
}

func (f *sourceFile) pyKwargAudienceValue(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || env == nil || depth > 8 {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if f.pyExprLooksLikeAudienceClaimRead(n, env) {
		return false
	}
	switch n.Kind() {
	case "none", "true", "false", "integer", "float":
		return false
	case "string":
		if lit := f.metadataLiteral(n, env); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		raw := strings.TrimSpace(f.text(n))
		return raw != "" && raw != `""` && raw != `''` && raw != `f""` && raw != `f''`
	case "concatenated_string":
		if lit := f.metadataLiteral(n, env); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		return false
	case "identifier":
		return f.pyIdentifierConfiguredAudience(n, env)
	case "attribute", "subscript":
		if f.isEnvReadExpr(n, env) {
			return f.pyEnvReadNonEmpty(n, env)
		}
		return f.pyIsConfigLikeBase(n)
	case "call":
		if f.isEnvReadExpr(n, env) {
			return f.pyEnvReadNonEmpty(n, env)
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			return f.pyIsConfigLikeBase(fn.ChildByFieldName("object"))
		}
		return false
	case "boolean_operator":
		op := n.ChildByFieldName("operator")
		if op != nil && op.Kind() == "or" {
			return f.pyKwargAudienceValue(n.ChildByFieldName("left"), env, depth+1) ||
				f.pyKwargAudienceValue(n.ChildByFieldName("right"), env, depth+1)
		}
		return false
	}
	return false
}

func (f *sourceFile) pyHasAudienceKwarg(args *sitter.Node, env *scope) bool {
	if args == nil {
		return false
	}
	aud := f.keyword(args, "audience")
	if aud == nil {
		return false
	}
	return f.pyKwargAudienceValue(aud, env, 0)
}

var pyAudienceKeySet = map[string]bool{
	"aud": true, "audience": true, "resource": true, "client_id": true, "clientid": true,
}

var pyActiveKeySet = map[string]bool{"active": true}

func (f *sourceFile) pyUnwrapAudienceExpr(n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && depth < 8; depth++ {
		n = unwrapPyExpr(n)
		if n != nil && (n.Kind() == "await" || n.Kind() == "await_expression") {
			n = firstChild(n)
			continue
		}
		break
	}
	return n
}

func pyClaimsProducerName(name string) bool {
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

func (f *sourceFile) pyProducesClaims(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > 8 || env == nil {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil {
			if fn.Kind() == "attribute" {
				attr := strings.ToLower(f.text(fn.ChildByFieldName("attribute")))
				if attr == "json" || attr == "get_json" {
					if f.pyProducesClaims(fn.ChildByFieldName("object"), env, depth+1) {
						return true
					}
				}
			}
			if f.isPyJWTDecode(n, fn, env) {
				return true
			}
			name := strings.ToLower(env.resolve(f.text(fn)))
			if name == "" {
				name = strings.ToLower(f.text(fn))
			}
			if pyClaimsProducerName(name) {
				return true
			}
		}
		for arg := range children(n.ChildByFieldName("arguments")) {
			if strings.Contains(strings.ToLower(f.text(arg)), "introspect") {
				return true
			}
		}
	case "attribute":
		return f.pyProducesClaims(n.ChildByFieldName("object"), env, depth+1)
	case "subscript":
		return f.pyProducesClaims(n.ChildByFieldName("value"), env, depth+1)
	}
	return false
}

func (f *sourceFile) pyRHSProducesClaims(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 || env == nil {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if n.Kind() == "identifier" && holders[f.text(n)] {
		return true
	}
	if f.pyProducesClaims(n, env, 0) {
		return true
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			attr := strings.ToLower(f.text(fn.ChildByFieldName("attribute")))
			if attr == "json" || attr == "get_json" {
				return f.pyRHSProducesClaims(fn.ChildByFieldName("object"), holders, env, depth+1)
			}
		}
	case "attribute":
		return f.pyRHSProducesClaims(n.ChildByFieldName("object"), holders, env, depth+1)
	case "subscript":
		return f.pyRHSProducesClaims(n.ChildByFieldName("value"), holders, env, depth+1)
	}
	return false
}

func (f *sourceFile) pyExprRootedInClaimSource(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return holders[f.text(n)]
	case "attribute":
		return f.pyExprRootedInClaimSource(n.ChildByFieldName("object"), holders, env, depth+1)
	case "subscript":
		return f.pyExprRootedInClaimSource(n.ChildByFieldName("value"), holders, env, depth+1)
	case "call":
		fn := n.ChildByFieldName("function")
		return (fn != nil && f.isPyJWTDecode(n, fn, env)) || f.pyProducesClaims(n, env, 0)
	}
	return false
}

func (f *sourceFile) pyExprFieldAccess(n *sitter.Node, keys map[string]bool, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "identifier":
		return keys[strings.ToLower(f.text(n))] && holders[f.text(n)]
	case "attribute":
		attr := strings.ToLower(strings.TrimSpace(f.text(n.ChildByFieldName("attribute"))))
		return keys[attr] && f.pyExprRootedInClaimSource(n.ChildByFieldName("object"), holders, env, depth+1)
	case "subscript":
		key := f.metadataLiteral(n.ChildByFieldName("subscript"), env)
		return key != nil && keys[strings.ToLower(strings.TrimSpace(*key))] &&
			f.pyExprRootedInClaimSource(n.ChildByFieldName("value"), holders, env, depth+1)
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return false
		}
		if fn.Kind() == "attribute" && strings.EqualFold(f.text(fn.ChildByFieldName("attribute")), "get") {
			key := f.metadataLiteral(firstChild(n.ChildByFieldName("arguments")), env)
			if key != nil && keys[strings.ToLower(strings.TrimSpace(*key))] {
				return f.pyExprRootedInClaimSource(fn.ChildByFieldName("object"), holders, env, depth+1)
			}
		}
		if f.text(fn) == "getattr" {
			args := n.ChildByFieldName("arguments")
			key := f.metadataLiteral(nthChild(args, 1), env)
			if key != nil && keys[strings.ToLower(strings.TrimSpace(*key))] {
				return f.pyExprRootedInClaimSource(nthChild(args, 0), holders, env, depth+1)
			}
		}
	}
	return false
}

func (f *sourceFile) pyAddPatternNames(n *sitter.Node, out map[string]bool) {
	if n == nil {
		return
	}
	switch n.Kind() {
	case "identifier":
		out[f.text(n)] = true
	case "pattern_list", "tuple_pattern", "list_pattern", "expression_list":
		for child := range children(n) {
			f.pyAddPatternNames(child, out)
		}
	}
}

func pyImplicitClaimHolderName(name string) bool {
	switch strings.ToLower(name) {
	case "authinfo", "auth_info", "claims", "payload", "tokeninfo", "token_info",
		"decoded", "verification", "jwtclaims", "jwt_claims":
		return true
	}
	return false
}

func (f *sourceFile) pyCollectClaimHolders(root *sitter.Node, env *scope) map[string]bool {
	holders := make(map[string]bool)
	if root == nil || env == nil {
		return holders
	}
	for p := root; p != nil; p = p.Parent() {
		if p.Kind() != "function_definition" {
			continue
		}
		if params := p.ChildByFieldName("parameters"); params != nil {
			for param := range children(params) {
				if ident := parameterName(param); ident != nil {
					name := f.text(ident)
					if pyImplicitClaimHolderName(name) {
						holders[name] = true
					}
				}
			}
		}
		break
	}
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		if n.Kind() != "assignment" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left != nil && right != nil && f.pyRHSProducesClaims(right, holders, env, 0) {
			f.pyAddPatternNames(left, holders)
		}
		return false
	})
	return holders
}

func (f *sourceFile) pyConfiguredAudienceValue(n *sitter.Node, holders map[string]bool, env *scope, depth int) bool {
	if n == nil || depth > 8 {
		return false
	}
	n = f.pyUnwrapAudienceExpr(n)
	if n == nil {
		return false
	}
	if f.pyExprFieldAccess(n, pyAudienceKeySet, holders, env, 0) {
		return false
	}
	switch n.Kind() {
	case "none", "true", "false", "integer", "float":
		return false
	case "string", "concatenated_string":
		if lit := f.metadataLiteral(n, env); lit != nil {
			return strings.TrimSpace(*lit) != ""
		}
		raw := strings.TrimSpace(f.text(n))
		return raw != "" && raw != `""` && raw != `''` && raw != `f""` && raw != `f''`
	case "identifier":
		if holders[f.text(n)] {
			return false
		}
		return f.pyIdentifierConfiguredAudience(n, env)
	case "unary_operator":
		return false
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op != nil && f.text(op) == "+" {
			return f.pyConfiguredAudienceValue(n.ChildByFieldName("left"), holders, env, depth+1) &&
				f.pyConfiguredAudienceValue(n.ChildByFieldName("right"), holders, env, depth+1)
		}
		return false
	case "attribute", "subscript":
		return !f.pyExprRootedInClaimSource(n, holders, env, 0)
	case "call":
		if f.isEnvReadExpr(n, env) {
			return f.pyEnvReadNonEmpty(n, env)
		}
		if f.pyProducesClaims(n, env, 0) {
			return false
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			return f.pyIsConfigLikeBase(fn.ChildByFieldName("object"))
		}
		return false
	case "list", "tuple", "set":
		count := 0
		for range children(n) {
			count++
		}
		return count > 0
	case "boolean_operator":
		op := n.ChildByFieldName("operator")
		if op != nil && op.Kind() == "or" {
			return f.pyConfiguredAudienceValue(n.ChildByFieldName("left"), holders, env, depth+1) ||
				f.pyConfiguredAudienceValue(n.ChildByFieldName("right"), holders, env, depth+1)
		}
		return false
	}
	return false
}

func (f *sourceFile) pySubtreeHasFieldAccess(root *sitter.Node, keys map[string]bool, holders map[string]bool, env *scope) bool {
	found := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		if f.pyExprFieldAccess(n, keys, holders, env, 0) {
			found = true
			return true
		}
		return false
	})
	return found
}

func (f *sourceFile) pyCallBindsAudience(n *sitter.Node, env *scope) bool {
	if n == nil || n.Kind() != "call" {
		return false
	}
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return false
	}
	resolved := strings.ToLower(env.resolve(f.text(fn)))
	if resolved == "" {
		resolved = strings.ToLower(f.text(fn))
	}
	last := resolved[strings.LastIndexByte(resolved, '.')+1:]
	matched := false
	for _, marker := range []string{"jwt", "verify", "decode", "introspect", "validate", "bearer"} {
		if strings.Contains(last, marker) || strings.Contains(resolved, marker) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	return f.pyHasAudienceKwarg(n.ChildByFieldName("arguments"), env)
}

func (f *sourceFile) pyBodyChecksAudienceWithHolders(root *sitter.Node, holders map[string]bool, env *scope) bool {
	if root == nil {
		return false
	}
	checked := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "comparison_operator":
			op := n.ChildByFieldName("operators")
			left, right := firstChild(n), nthChild(n, 1)
			if op == nil || left == nil || right == nil || nthChild(n, 2) != nil || f.text(left) == f.text(right) {
				return false
			}
			opKind := op.Kind()
			if opKind != "==" && opKind != "!=" && opKind != "is" && opKind != "is not" && opKind != "in" && opKind != "not in" {
				return false
			}
			if f.pyExprFieldAccess(left, pyAudienceKeySet, holders, env, 0) &&
				f.pyConfiguredAudienceValue(right, holders, env, 0) {
				checked = true
				return true
			}
			if f.pyExprFieldAccess(right, pyAudienceKeySet, holders, env, 0) &&
				f.pyConfiguredAudienceValue(left, holders, env, 0) {
				checked = true
				return true
			}
		case "call":
			if f.pyCallBindsAudience(n, env) {
				checked = true
				return true
			}
			fn := n.ChildByFieldName("function")
			if fn != nil {
				resolved := env.resolve(f.text(fn))
				if resolved == "" {
					resolved = f.text(fn)
				}
				if resolved == "secrets.compare_digest" || resolved == "hmac.compare_digest" {
					args := n.ChildByFieldName("arguments")
					a0, a1 := nthChild(args, 0), nthChild(args, 1)
					if a0 != nil && a1 != nil &&
						((f.pyExprFieldAccess(a0, pyAudienceKeySet, holders, env, 0) && f.pyConfiguredAudienceValue(a1, holders, env, 0)) ||
							(f.pyExprFieldAccess(a1, pyAudienceKeySet, holders, env, 0) && f.pyConfiguredAudienceValue(a0, holders, env, 0))) {
						checked = true
						return true
					}
				}
			}
		}
		return false
	})
	return checked
}

func (f *sourceFile) pyBodyChecksAudience(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	return f.pyBodyChecksAudienceWithHolders(root, f.pyCollectClaimHolders(root, env), env)
}

func (f *sourceFile) pyBodyHasIntrospectionCall(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	found := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		if n.Kind() != "call" {
			return false
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && strings.Contains(strings.ToLower(env.resolve(f.text(fn))), "introspect") {
			found = true
			return true
		}
		if fn != nil && strings.Contains(strings.ToLower(f.text(fn)), "introspect") {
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

func (f *sourceFile) pyBodyHasActiveGuard(root *sitter.Node, holders map[string]bool, env *scope) bool {
	if root == nil {
		return false
	}
	guard := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "if_statement", "elif_clause":
			if cond := n.ChildByFieldName("condition"); cond != nil && f.pySubtreeHasFieldAccess(cond, pyActiveKeySet, holders, env) {
				guard = true
				return true
			}
		case "conditional_expression":
			if cond := nthChild(n, 1); cond != nil && f.pySubtreeHasFieldAccess(cond, pyActiveKeySet, holders, env) {
				guard = true
				return true
			}
		case "comparison_operator":
			for operand := range children(n) {
				if f.pyExprFieldAccess(operand, pyActiveKeySet, holders, env, 0) {
					guard = true
					return true
				}
			}
		case "boolean_operator":
			if f.pyExprFieldAccess(n.ChildByFieldName("left"), pyActiveKeySet, holders, env, 0) ||
				f.pyExprFieldAccess(n.ChildByFieldName("right"), pyActiveKeySet, holders, env, 0) {
				guard = true
				return true
			}
		}
		return false
	})
	return guard
}

func (f *sourceFile) pyBodyIntrospectsAndChecks(root *sitter.Node, env *scope) bool {
	if root == nil || !f.pyBodyHasIntrospectionCall(root, env) {
		return false
	}
	holders := f.pyCollectClaimHolders(root, env)
	if !f.pyBodyHasActiveGuard(root, holders, env) {
		return false
	}
	return f.pyBodyChecksAudienceWithHolders(root, holders, env)
}

func (f *sourceFile) pyEnclosingBody(n *sitter.Node) *sitter.Node {
	for p := n; p != nil; p = p.Parent() {
		if p.Kind() == "function_definition" {
			if body := p.ChildByFieldName("body"); body != nil {
				return body
			}
			return p
		}
		if p.Kind() == "lambda" {
			return p
		}
	}
	return f.rootNode
}

func (f *sourceFile) pyBodyHasJWTCall(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	found := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		if n.Kind() == "call" {
			fn := n.ChildByFieldName("function")
			if fn != nil && (strings.HasSuffix(strings.ToLower(f.text(fn)), "jwt.decode") || strings.HasSuffix(strings.ToLower(strings.TrimSpace(f.text(fn))), ".decode") && strings.Contains(strings.ToLower(f.text(fn)), "jwt")) {
				found = true
				return true
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) inspectPythonJWTDecode(n, fn, args *sitter.Node, env *scope) {
	if !f.isPyJWTDecode(n, fn, env) {
		return
	}
	disabled := f.pyOptionsDisablesAudience(args, env)
	hasAud := f.pyHasAudienceKwarg(args, env)
	if !disabled && hasAud {
		return
	}
	body := f.pyEnclosingBody(n)
	if f.pyBodyChecksAudience(body, env) || f.pyBodyIntrospectsAndChecks(body, env) {
		return
	}
	detail := "jwt.decode omits an audience binding for the MCP resource server."
	if disabled {
		detail = "jwt.decode disables aud verification and omits an audience binding."
	}
	f.recordOAuthIssue(ruleOAuthMissingAudience, "oauth_missing_audience", n, detail, "jwt.decode")
}

func (f *sourceFile) inspectPythonVerifyTokenFunction(fn *sitter.Node, env *scope) {
	if fn == nil || fn.Kind() != "function_definition" {
		return
	}
	name := f.text(fn.ChildByFieldName("name"))
	if name != "verify_token" && name != "verify_access_token" {
		return
	}
	body := fn.ChildByFieldName("body")
	if body == nil || f.pyBodyHasJWTCall(body, env) {
		return
	}
	if f.pyBodyChecksAudience(body, env) || f.pyBodyIntrospectsAndChecks(body, env) {
		return
	}
	locNode := fn.ChildByFieldName("name")
	if locNode == nil {
		locNode = fn
	}
	f.recordOAuthIssue(ruleOAuthMissingAudience, "oauth_missing_audience", locNode,
		name+" omits aud, resource, or client_id validation against a configured value.",
		name)
}
