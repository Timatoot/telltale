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

func isPyAuthSecretEnvKey(key string) bool {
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

func (f *sourceFile) pyEnvLookupIsAuthSecret(args *sitter.Node, env *scope) bool {
	if args == nil {
		return false
	}
	keyArg := f.keyword(args, "key")
	if keyArg == nil {
		keyArg = firstChild(args)
		if keyArg != nil && (keyArg.Kind() == "keyword_argument" || keyArg.Kind() == "list_splat" || keyArg.Kind() == "dictionary_splat") {
			return false
		}
	}
	lit := f.metadataLiteral(keyArg, env)
	if lit == nil {
		return false
	}
	return isPyAuthSecretEnvKey(*lit)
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
// auth-secret-shaped environment lookup whose missing-value fallback is empty
// or absent.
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
			return f.pyEnvLookupIsAuthSecret(args, env) && f.pyEnvLookupHasEmptyDefault(args, env)
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "identifier" {
			switch f.text(fn) {
			case "str", "bytes":
				return f.pyEmptyEnvSecret(firstChild(n.ChildByFieldName("arguments")), env, depth+1)
			}
		}
		if fn != nil && fn.Kind() == "attribute" {
			if isAuthScalarTransform(f.text(fn.ChildByFieldName("attribute"))) {
				return f.pyEmptyEnvSecret(fn.ChildByFieldName("object"), env, depth+1)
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
		op := n.ChildByFieldName("operator")
		if op == nil || f.text(op) != "+" {
			return false
		}
		return f.pyEmptyEnvSecret(n.ChildByFieldName("left"), env, depth+1) ||
			f.pyEmptyEnvSecret(n.ChildByFieldName("right"), env, depth+1)
	case "string", "concatenated_string", "interpolation":
		for child := range children(n) {
			if child.Kind() == "interpolation" {
				for inner := range children(child) {
					if f.pyEmptyEnvSecret(inner, env, depth+1) {
						return true
					}
				}
				continue
			}
			if child.Kind() == "expression" || child.Kind() == "call" ||
				child.Kind() == "identifier" || child.Kind() == "attribute" || child.Kind() == "binary_operator" ||
				child.Kind() == "boolean_operator" || child.Kind() == "concatenated_string" || child.Kind() == "string" {
				if f.pyEmptyEnvSecret(child, env, depth+1) {
					return true
				}
			}
		}
		return false
	case "conditional_expression":
		// Only propagate when the conditional is a direct empty-fallback
		// expression (e.g. `TOKEN if TOKEN else ""`), never arbitrary
		// path/config selection.
		body := nthChild(n, 0)
		alt := nthChild(n, 2)
		if f.pyEmptyEnvSecret(body, env, depth+1) && f.isAbsentAuthLiteral(alt) {
			return true
		}
		return f.pyEmptyEnvSecret(alt, env, depth+1) && f.isAbsentAuthLiteral(body)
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
			if args, ok := f.isPyEnvLookupCall(cur, env); ok && f.pyEnvLookupIsAuthSecret(args, env) && f.pyEnvLookupHasEmptyDefault(args, env) {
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
		if cur.Kind() == "identifier" && env != nil {
			if b := env.lookup(f.text(cur)); b.emptyEnvSecret && b.emptyEnvSecretNode != nil {
				for _, cand := range f.pyWeakSecretCandidates(cur, env) {
					if f.pySameSecretExpr(cand, weak, env) {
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

func (f *sourceFile) pyIsLiteralOrConstantOperand(n *sitter.Node) bool {
	n = unwrapPyExpr(n)
	if n == nil {
		return true
	}
	switch n.Kind() {
	case "string", "concatenated_string", "integer", "float", "true", "false", "none", "tuple", "list", "set":
		return true
	}
	return false
}

func (f *sourceFile) pyExprIsWeakTruthyCheck(n, weak *sitter.Node, env *scope) bool {
	n = unwrapPyExpr(n)
	if n == nil || weak == nil {
		return false
	}
	if f.pySameSecretExpr(n, weak, env) {
		return true
	}
	switch n.Kind() {
	case "call":
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "identifier" && f.text(fn) == "bool" {
			return f.pySameSecretExpr(firstChild(n.ChildByFieldName("arguments")), weak, env)
		}
	case "comparison_operator":
		op := n.ChildByFieldName("operators")
		left, right := firstChild(n), nthChild(n, 1)
		if op == nil || left == nil || right == nil || nthChild(n, 2) != nil {
			return false
		}
		switch op.Kind() {
		case "!=", "is not":
			if f.pySameSecretExpr(left, weak, env) && f.isAbsentAuthLiteral(right) {
				return true
			}
			if f.pySameSecretExpr(right, weak, env) && f.isAbsentAuthLiteral(left) {
				return true
			}
		case ">":
			if left.Kind() == "call" && f.text(left.ChildByFieldName("function")) == "len" &&
				f.pySameSecretExpr(firstChild(left.ChildByFieldName("arguments")), weak, env) &&
				f.text(unwrapPyExpr(right)) == "0" {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pyCollectAndConjuncts(cond *sitter.Node, out *[]*sitter.Node) {
	cond = unwrapPyExpr(cond)
	if cond == nil {
		return
	}
	if cond.Kind() == "boolean_operator" {
		if op := cond.ChildByFieldName("operator"); op != nil && op.Kind() == "and" {
			f.pyCollectAndConjuncts(cond.ChildByFieldName("left"), out)
			f.pyCollectAndConjuncts(cond.ChildByFieldName("right"), out)
			return
		}
	}
	*out = append(*out, cond)
}

func (f *sourceFile) pyOperandIsSuppliedCredential(n, weak *sitter.Node, env *scope) bool {
	n = unwrapPyExpr(n)
	if n == nil || f.pyIsLiteralOrConstantOperand(n) {
		return false
	}
	if f.pyNodeMentionsWeak(n, weak, env) || f.pyEmptyEnvSecret(n, env, 0) {
		return false
	}
	if f.pyNodeMentionsHeader(n, env) {
		return true
	}
	// Accept non-env runtime values (e.g. a supplied header/token parameter or
	// derived local variable such as `supplied = (x_token or "").encode()`).
	return true
}

func (f *sourceFile) pyConditionHasAuthComparison(cond, weak *sitter.Node, env *scope) bool {
	if cond == nil || weak == nil {
		return false
	}
	hasAuthComparison := false
	f.pythonSubtree(cond, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "comparison_operator":
			op := n.ChildByFieldName("operators")
			left, right := firstChild(n), nthChild(n, 1)
			if op == nil || left == nil || right == nil || nthChild(n, 2) != nil {
				return false
			}
			opKind := op.Kind()
			if opKind != "==" && opKind != "!=" {
				return false
			}
			if f.pyNodeMentionsWeak(left, weak, env) && f.pyOperandIsSuppliedCredential(right, weak, env) {
				hasAuthComparison = true
				return true
			}
			if f.pyNodeMentionsWeak(right, weak, env) && f.pyOperandIsSuppliedCredential(left, weak, env) {
				hasAuthComparison = true
				return true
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
					hasWeak, hasSupplied := false, false
					for arg := range children(n.ChildByFieldName("arguments")) {
						if arg.Kind() == "keyword_argument" {
							arg = arg.ChildByFieldName("value")
						}
						if f.pyNodeMentionsWeak(arg, weak, env) {
							hasWeak = true
						} else if f.pyOperandIsSuppliedCredential(arg, weak, env) {
							hasSupplied = true
						}
					}
					if hasWeak && hasSupplied {
						hasAuthComparison = true
						return true
					}
				}
			}
		}
		return false
	})
	return hasAuthComparison
}

func (f *sourceFile) pyConditionGatesRejectionOnWeak(cond, weak *sitter.Node, env *scope) bool {
	var conjuncts []*sitter.Node
	f.pyCollectAndConjuncts(cond, &conjuncts)
	if len(conjuncts) < 2 {
		return false
	}
	hasWeakTruthy := false
	hasAuthCheck := false
	for _, part := range conjuncts {
		if f.pyExprIsWeakTruthyCheck(part, weak, env) {
			hasWeakTruthy = true
			continue
		}
		if f.pyConditionHasAuthComparison(part, weak, env) {
			hasAuthCheck = true
		}
	}
	return hasWeakTruthy && hasAuthCheck
}

func (f *sourceFile) pyEnclosingIfGuardsWeakTruthy(ifStmt, weak *sitter.Node, env *scope) bool {
	for p := ifStmt.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == "function_definition" || p.Kind() == "class_definition" || p.Kind() == "lambda" {
			return false
		}
		if p.Kind() == "if_statement" || p.Kind() == "elif_clause" {
			consequence := p.ChildByFieldName("consequence")
			if consequence == nil || ifStmt.StartByte() < consequence.StartByte() || ifStmt.EndByte() > consequence.EndByte() {
				continue
			}
			var conjuncts []*sitter.Node
			f.pyCollectAndConjuncts(p.ChildByFieldName("condition"), &conjuncts)
			guardsWeak := false
			for _, part := range conjuncts {
				if f.pyExprIsWeakTruthyCheck(part, weak, env) {
					guardsWeak = true
					break
				}
			}
			if !guardsWeak {
				continue
			}
			// If the enclosing `if secret:` has an `else:` branch that rejects
			// auth, the empty-secret path is fail-closed, not fail-open.
			if alt := p.ChildByFieldName("alternative"); alt != nil && alt.Kind() == "else_clause" {
				if f.pyBlockRejectsAuth(alt.ChildByFieldName("body"), env) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func (f *sourceFile) pyIsSystemExitRaise(stmt *sitter.Node) bool {
	if stmt == nil || stmt.Kind() != "raise_statement" {
		return false
	}
	exc := unwrapPyExpr(firstChild(stmt))
	if exc == nil {
		return false
	}
	if exc.Kind() == "call" {
		exc = unwrapPyExpr(exc.ChildByFieldName("function"))
	}
	return exc != nil && strings.TrimSpace(f.text(exc)) == "SystemExit"
}

func (f *sourceFile) pyBlockRejectsAuth(block *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	for stmt := range children(block) {
		switch stmt.Kind() {
		case "raise_statement":
			if f.pyIsSystemExitRaise(stmt) {
				return false
			}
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

func (f *sourceFile) pyBlockRejectsWithHTTPStatus(block *sitter.Node, env *scope) bool {
	if block == nil {
		return false
	}
	found := false
	f.pythonSubtree(block, func(n *sitter.Node) bool {
		switch n.Kind() {
		case "return_statement":
			if f.rejectsReturnStmt(n, env) {
				found = true
				return true
			}
		case "raise_statement":
			if f.pyIsSystemExitRaise(n) {
				return false
			}
			exc := unwrapPyExpr(firstChild(n))
			if exc != nil && exc.Kind() == "call" {
				fn := f.text(exc.ChildByFieldName("function"))
				lower := strings.ToLower(fn)
				if strings.Contains(lower, "httpexception") || strings.Contains(lower, "authenticationerror") ||
					strings.Contains(lower, "unauthorized") || strings.Contains(lower, "forbidden") ||
					strings.Contains(lower, "permissiondenied") {
					found = true
					return true
				}
				args := exc.ChildByFieldName("arguments")
				if code := f.keyword(args, "status_code"); code != nil {
					t := strings.TrimSpace(f.text(code))
					if t == "401" || t == "403" || strings.Contains(t, "401") || strings.Contains(t, "403") {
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

func (f *sourceFile) pyIsAuthGuardFunction(fn *sitter.Node, env *scope) bool {
	if fn == nil || fn.Kind() != "function_definition" {
		return false
	}
	name := strings.ToLower(f.text(fn.ChildByFieldName("name")))
	for _, marker := range []string{
		"auth", "verify", "check_token", "require_token", "validate_token",
		"gate", "guard", "middleware", "dispatch", "__call__", "bearer", "api_key", "protect",
	} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	if params := fn.ChildByFieldName("parameters"); params != nil {
		for param := range children(params) {
			if ident := parameterName(param); ident != nil {
				pname := strings.ToLower(f.text(ident))
				switch pname {
				case "request", "req", "headers", "authorization", "auth_header",
					"x_token", "x_api_key", "api_key", "token", "access_token",
					"bearer", "credentials", "creds", "auth", "scope", "call_next", "next", "websocket":
					return true
				}
			}
			raw := f.text(param)
			for _, marker := range []string{
				"Header(", "Security(", "Depends(", "HTTPBearer", "HTTPAuthorizationCredentials",
				"APIKeyHeader", "Request", "HTTPConnection", "WebSocket",
			} {
				if strings.Contains(raw, marker) {
					return true
				}
			}
		}
	}
	body := fn.ChildByFieldName("body")
	if body != nil {
		if f.pyBlockRejectsWithHTTPStatus(body, env) || f.pyNodeMentionsHeader(body, env) {
			return true
		}
	}
	return false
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
	fn := pyEnclosingFunction(ifStmt)
	if !f.pyIsAuthGuardFunction(fn, env) {
		return
	}
	// if not secret: return True / call_next()
	if weak := f.pyConditionFalsyWeakSecret(cond, env); weak != nil && f.pyBlockFailOpenAllows(consequence, env) {
		f.recordTransportAuthIssue(ruleAuthFailOpenSecret, "auth_fail_open_secret", ifStmt,
			"Environment secret defaults to an empty value and a fail-open guard permits requests when it is unset.",
			strings.TrimSpace(f.text(weak)))
		return
	}
	// if secret and <auth mismatch>: reject (or nested inside `if secret:`).
	// Reject branch is skipped when the secret falls back to empty, unless a
	// non-empty guard protects it.
	if !f.pyBlockRejectsAuth(consequence, env) {
		return
	}
	weak := f.pyWeakSecretNodeIn(cond, env)
	if weak == nil {
		return
	}
	gated := f.pyConditionGatesRejectionOnWeak(cond, weak, env) ||
		(f.pyConditionHasAuthComparison(cond, weak, env) && f.pyEnclosingIfGuardsWeakTruthy(ifStmt, weak, env))
	if !gated {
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
			// A bare presence/falsiness check (`if not raw_token:`) is not
			// itself an authorization check; comparisons and verifier calls
			// inside the condition return true above.
			return false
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

func pyIsCallbackOrMagicLinkPath(route string) bool {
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

func pyIsCallbackOrMagicLinkName(name string) bool {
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

func (f *sourceFile) pyInMagicLinkOrAuthCallback(n *sitter.Node, env *scope) bool {
	fn := pyEnclosingFunction(n)
	if fn == nil {
		return false
	}
	if pyIsCallbackOrMagicLinkName(f.text(fn.ChildByFieldName("name"))) {
		return true
	}
	if dec := fn.Parent(); dec != nil && dec.Kind() == "decorated_definition" {
		for child := range children(dec) {
			if child.Kind() != "decorator" {
				continue
			}
			call := unwrapPyExpr(firstChild(child))
			if call == nil || call.Kind() != "call" {
				continue
			}
			if firstArg := firstChild(call.ChildByFieldName("arguments")); firstArg != nil {
				if lit := f.metadataLiteral(firstArg, env); lit != nil && pyIsCallbackOrMagicLinkPath(*lit) {
					return true
				}
			}
		}
	}
	if body := fn.ChildByFieldName("body"); body != nil {
		redemption := false
		f.pythonSubtree(body, func(cur *sitter.Node) bool {
			switch cur.Kind() {
			case "call":
				callee := strings.ToLower(f.text(cur.ChildByFieldName("function")))
				for _, marker := range []string{"link_token", "linktoken", "magic_link", "magiclink", "pending_link", "signin_link", "login_link", "verify_email", "reset_token"} {
					if strings.Contains(callee, marker) {
						redemption = true
						return true
					}
				}
			case "string", "concatenated_string":
				if lit := f.metadataLiteral(cur, env); lit != nil {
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
		if redemption {
			return true
		}
	}
	return false
}

func (f *sourceFile) inspectPyQueryTokenExtraction(n *sitter.Node, env *scope) {
	_, loc := f.pyQueryTokenExpr(n, env, 0)
	if loc == nil || loc.Id() != n.Id() {
		return
	}
	if f.pyInMagicLinkOrAuthCallback(n, env) {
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
	if f.pyInMagicLinkOrAuthCallback(n, env) {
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

func (f *sourceFile) pyOptionsDictDisablesAudience(opts *sitter.Node, env *scope) bool {
	opts = unwrapPyExpr(opts)
	if opts == nil || opts.Kind() != "dictionary" {
		return false
	}
	for pair := range children(opts) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.metadataLiteral(pair.ChildByFieldName("key"), env)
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

func (f *sourceFile) pyKwargsDictDisablesAudience(dict *sitter.Node, env *scope) bool {
	dict = unwrapPyExpr(dict)
	if dict == nil || dict.Kind() != "dictionary" {
		return false
	}
	for pair := range children(dict) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.metadataLiteral(pair.ChildByFieldName("key"), env)
		if key != nil && *key == "options" && f.pyOptionsDictDisablesAudience(pair.ChildByFieldName("value"), env) {
			return true
		}
	}
	return false
}

func (f *sourceFile) pyKwargsSplatDisablesAudience(splatExpr, call *sitter.Node, env *scope) bool {
	splatExpr = unwrapPyExpr(splatExpr)
	if splatExpr == nil {
		return false
	}
	if splatExpr.Kind() == "dictionary" {
		return f.pyKwargsDictDisablesAudience(splatExpr, env)
	}
	if splatExpr.Kind() != "identifier" {
		return false
	}
	varName := f.text(splatExpr)
	body := f.pyEnclosingBody(call)
	if body == nil {
		return false
	}
	disabled := false
	f.pythonSubtree(body, func(n *sitter.Node) bool {
		if call != nil && n.StartByte() >= call.StartByte() {
			return false
		}
		switch n.Kind() {
		case "assignment":
			left := unwrapPyExpr(n.ChildByFieldName("left"))
			right := n.ChildByFieldName("right")
			if left == nil || right == nil {
				return false
			}
			if left.Kind() == "identifier" && f.text(left) == varName {
				if f.pyKwargsDictDisablesAudience(right, env) {
					disabled = true
					return true
				}
			}
			if left.Kind() == "subscript" {
				base := unwrapPyExpr(left.ChildByFieldName("value"))
				if base != nil && base.Kind() == "identifier" && f.text(base) == varName {
					if key := f.metadataLiteral(left.ChildByFieldName("subscript"), env); key != nil && *key == "options" {
						if f.pyOptionsDictDisablesAudience(right, env) {
							disabled = true
							return true
						}
					}
				}
				if base != nil && base.Kind() == "subscript" {
					outer := unwrapPyExpr(base.ChildByFieldName("value"))
					outerKey := f.metadataLiteral(base.ChildByFieldName("subscript"), env)
					innerKey := f.metadataLiteral(left.ChildByFieldName("subscript"), env)
					val := unwrapPyExpr(right)
					if outer != nil && outer.Kind() == "identifier" && f.text(outer) == varName &&
						outerKey != nil && *outerKey == "options" &&
						innerKey != nil && *innerKey == "verify_aud" &&
						val != nil && val.Kind() == "false" {
						disabled = true
						return true
					}
				}
			}
		case "call":
			fn := n.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" {
				base := unwrapPyExpr(fn.ChildByFieldName("object"))
				if base != nil && base.Kind() == "identifier" && f.text(base) == varName && f.text(fn.ChildByFieldName("attribute")) == "update" {
					cargs := n.ChildByFieldName("arguments")
					if f.pyKwargsDictDisablesAudience(firstChild(cargs), env) {
						disabled = true
						return true
					}
					if opts := f.keyword(cargs, "options"); opts != nil && f.pyOptionsDictDisablesAudience(opts, env) {
						disabled = true
						return true
					}
				}
			}
		}
		return false
	})
	return disabled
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
	if f.pyOptionsDictDisablesAudience(opts, env) {
		return true
	}
	call := args.Parent()
	for arg := range children(args) {
		if arg.Kind() == "dictionary_splat" {
			if f.pyKwargsSplatDisablesAudience(firstChild(arg), call, env) {
				return true
			}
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

func pyHasUntrustedContainerSegment(text string) bool {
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

func (f *sourceFile) pyIsConfigLikeBase(n *sitter.Node) bool {
	n = unwrapPyExpr(n)
	if n == nil {
		return false
	}
	if pyHasUntrustedContainerSegment(f.text(n)) {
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
		name := f.text(n)
		if name == "self" || name == "cls" {
			return true
		}
		return pyConfigLikeText(name)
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

func (f *sourceFile) pyDictHasAudienceKey(dict *sitter.Node, env *scope) bool {
	dict = unwrapPyExpr(dict)
	if dict == nil || dict.Kind() != "dictionary" {
		return false
	}
	for pair := range children(dict) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.metadataLiteral(pair.ChildByFieldName("key"), env)
		if key != nil && *key == "audience" {
			if f.pyKwargAudienceValue(pair.ChildByFieldName("value"), env, 0) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) pyKwargsSplatHasAudience(splatExpr, call *sitter.Node, env *scope) bool {
	splatExpr = unwrapPyExpr(splatExpr)
	if splatExpr == nil {
		return false
	}
	if splatExpr.Kind() == "dictionary" {
		return f.pyDictHasAudienceKey(splatExpr, env)
	}
	if splatExpr.Kind() != "identifier" {
		return false
	}
	varName := f.text(splatExpr)
	body := f.pyEnclosingBody(call)
	if body == nil {
		return false
	}
	found := false
	f.pythonSubtree(body, func(n *sitter.Node) bool {
		if call != nil && n.StartByte() >= call.StartByte() {
			return false
		}
		switch n.Kind() {
		case "assignment":
			left := unwrapPyExpr(n.ChildByFieldName("left"))
			right := n.ChildByFieldName("right")
			if left == nil || right == nil {
				return false
			}
			if left.Kind() == "identifier" && f.text(left) == varName {
				if f.pyDictHasAudienceKey(right, env) {
					found = true
					return true
				}
			}
			if left.Kind() == "subscript" {
				base := unwrapPyExpr(left.ChildByFieldName("value"))
				if base != nil && base.Kind() == "identifier" && f.text(base) == varName {
					if key := f.metadataLiteral(left.ChildByFieldName("subscript"), env); key != nil && *key == "audience" {
						if f.pyKwargAudienceValue(right, env, 0) {
							found = true
							return true
						}
					}
				}
			}
		case "call":
			fn := n.ChildByFieldName("function")
			if fn != nil && fn.Kind() == "attribute" {
				base := unwrapPyExpr(fn.ChildByFieldName("object"))
				if base != nil && base.Kind() == "identifier" && f.text(base) == varName {
					method := f.text(fn.ChildByFieldName("attribute"))
					cargs := n.ChildByFieldName("arguments")
					switch method {
					case "setdefault":
						if key := f.metadataLiteral(nthChild(cargs, 0), env); key != nil && *key == "audience" {
							if f.pyKwargAudienceValue(nthChild(cargs, 1), env, 0) {
								found = true
								return true
							}
						}
					case "update":
						if f.pyDictHasAudienceKey(firstChild(cargs), env) {
							found = true
							return true
						}
						if aud := f.keyword(cargs, "audience"); aud != nil && f.pyKwargAudienceValue(aud, env, 0) {
							found = true
							return true
						}
					}
				}
			}
		}
		return false
	})
	return found
}

func (f *sourceFile) pyHasAudienceKwarg(args *sitter.Node, env *scope) bool {
	if args == nil {
		return false
	}
	if aud := f.keyword(args, "audience"); aud != nil {
		return f.pyKwargAudienceValue(aud, env, 0)
	}
	call := args.Parent()
	for arg := range children(args) {
		if arg.Kind() == "dictionary_splat" {
			if f.pyKwargsSplatHasAudience(firstChild(arg), call, env) {
				return true
			}
		}
	}
	return false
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
			if attr == "json" || attr == "get_json" || attr == "get" {
				return f.pyRHSProducesClaims(fn.ChildByFieldName("object"), holders, env, depth+1)
			}
		}
		if fn != nil && f.text(fn) == "getattr" {
			return f.pyRHSProducesClaims(firstChild(n.ChildByFieldName("arguments")), holders, env, depth+1)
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
	f.pyCollectClaimHoldersInto(root, env, holders)
	return holders
}

func (f *sourceFile) pyCollectClaimHoldersInto(root *sitter.Node, env *scope, holders map[string]bool) {
	if root == nil || env == nil || holders == nil {
		return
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
	args := n.ChildByFieldName("arguments")
	return f.pyHasAudienceKwarg(args, env) && !f.pyOptionsDisablesAudience(args, env)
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

func (f *sourceFile) findPyLocalHelperFunction(anchor *sitter.Node, methodOnSelf bool, name string) *sitter.Node {
	if name == "" {
		return nil
	}
	if methodOnSelf {
		for p := anchor; p != nil; p = p.Parent() {
			if p.Kind() != "class_definition" {
				continue
			}
			body := p.ChildByFieldName("body")
			if body == nil {
				return nil
			}
			for stmt := range children(body) {
				fn := stmt
				if fn.Kind() == "decorated_definition" {
					fn = fn.ChildByFieldName("definition")
				}
				if fn != nil && fn.Kind() == "function_definition" && f.text(fn.ChildByFieldName("name")) == name {
					return fn
				}
			}
			return nil
		}
		return nil
	}
	if f.rootNode == nil {
		return nil
	}
	for stmt := range children(f.rootNode) {
		fn := stmt
		if fn.Kind() == "decorated_definition" {
			fn = fn.ChildByFieldName("definition")
		}
		if fn != nil && fn.Kind() == "function_definition" && f.text(fn.ChildByFieldName("name")) == name {
			return fn
		}
	}
	return nil
}

func (f *sourceFile) pyHelperCallChecksAudience(call *sitter.Node, holders map[string]bool, env *scope, depth int, seen map[uintptr]bool) bool {
	if call == nil || depth >= 2 || call.Kind() != "call" {
		return false
	}
	fnExpr := call.ChildByFieldName("function")
	if fnExpr == nil {
		return false
	}
	var helper *sitter.Node
	switch fnExpr.Kind() {
	case "attribute":
		obj := unwrapPyExpr(fnExpr.ChildByFieldName("object"))
		if obj != nil && obj.Kind() == "identifier" {
			switch f.text(obj) {
			case "self", "cls":
				helper = f.findPyLocalHelperFunction(call, true, f.text(fnExpr.ChildByFieldName("attribute")))
			}
		}
	case "identifier":
		helper = f.findPyLocalHelperFunction(call, false, f.text(fnExpr))
	}
	if helper == nil || seen[helper.Id()] {
		return false
	}
	// Collect which arguments pass a claim holder (or direct jwt.decode result).
	var claimArgPositions []int
	var claimArgKeywords []string
	pos := 0
	for arg := range children(call.ChildByFieldName("arguments")) {
		if arg.Kind() == "keyword_argument" {
			k := f.text(arg.ChildByFieldName("name"))
			v := arg.ChildByFieldName("value")
			if f.pyExprRootedInClaimSource(v, holders, env, 0) {
				claimArgKeywords = append(claimArgKeywords, k)
			}
			continue
		}
		if arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			continue
		}
		if f.pyExprRootedInClaimSource(arg, holders, env, 0) {
			claimArgPositions = append(claimArgPositions, pos)
		}
		pos++
	}
	if len(claimArgPositions) == 0 && len(claimArgKeywords) == 0 {
		return false
	}
	body := helper.ChildByFieldName("body")
	if body == nil {
		return false
	}
	seen[helper.Id()] = true
	helperHolders := make(map[string]bool)
	// Seed mapped claim argument parameter names before scanning assignments so
	// derived locals (e.g. `aud = data.get("aud")`) inherit claim-holder status.
	if params := helper.ChildByFieldName("parameters"); params != nil {
		paramIdx := 0
		isMethod := fnExpr.Kind() == "attribute"
		for param := range children(params) {
			ident := parameterName(param)
			if ident == nil {
				continue
			}
			pname := f.text(ident)
			if isMethod && paramIdx == 0 && (pname == "self" || pname == "cls") {
				isMethod = false
				continue
			}
			for _, p := range claimArgPositions {
				if p == paramIdx {
					helperHolders[pname] = true
				}
			}
			for _, kw := range claimArgKeywords {
				if kw == pname {
					helperHolders[pname] = true
				}
			}
			paramIdx++
		}
	}
	f.pyCollectClaimHoldersInto(body, env, helperHolders)
	return f.pyBodyChecksAudienceDepth(body, helperHolders, env, depth+1, seen)
}

func (f *sourceFile) pyBodyChecksAudienceDepth(root *sitter.Node, holders map[string]bool, env *scope, depth int, seen map[uintptr]bool) bool {
	if root == nil || depth > 2 {
		return false
	}
	if f.pyBodyChecksAudienceWithHolders(root, holders, env) {
		return true
	}
	checked := false
	f.pythonSubtree(root, func(n *sitter.Node) bool {
		if n.Kind() == "call" && f.pyHelperCallChecksAudience(n, holders, env, depth, seen) {
			checked = true
			return true
		}
		return false
	})
	return checked
}

func (f *sourceFile) pyBodyChecksAudience(root *sitter.Node, env *scope) bool {
	if root == nil {
		return false
	}
	seen := make(map[uintptr]bool)
	if fn := pyEnclosingFunction(root); fn != nil {
		seen[fn.Id()] = true
	}
	return f.pyBodyChecksAudienceDepth(root, f.pyCollectClaimHolders(root, env), env, 0, seen)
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

func (f *sourceFile) pyJWTDecodeIsNonBearer(n, args *sitter.Node, env *scope) bool {
	if args == nil {
		return false
	}
	tokenArg := f.keyword(args, "jwt")
	if tokenArg == nil {
		tokenArg = firstChild(args)
		if tokenArg != nil && (tokenArg.Kind() == "keyword_argument" || tokenArg.Kind() == "list_splat" || tokenArg.Kind() == "dictionary_splat") {
			tokenArg = nil
		}
	}
	tokenArg = unwrapPyExpr(tokenArg)
	if tokenArg != nil {
		lowerArg := strings.ToLower(strings.TrimSpace(f.text(tokenArg)))
		// Client-side / OIDC id_token decode (not an MCP Bearer access token).
		if strings.Contains(lowerArg, "id_token") || strings.Contains(lowerArg, "idtoken") {
			return true
		}
		// Internal OIDC state / CSRF / nonce / session cookie JWT.
		for _, marker := range []string{"state", "csrf", "nonce", "cookie"} {
			if lowerArg == marker || strings.HasSuffix(lowerArg, "_"+marker) || strings.HasPrefix(lowerArg, marker+"_") || strings.HasSuffix(lowerArg, "."+marker) {
				return true
			}
		}
	}
	// Check enclosing function name for internal OIDC state/CSRF/nonce/cookie verification
	// using whole-segment matching so identifiers like `verify_stateless_jwt` stay audited.
	if fn := pyEnclosingFunction(n); fn != nil {
		fnName := strings.ToLower(f.text(fn.ChildByFieldName("name")))
		if !strings.Contains(fnName, "access_token") && !strings.Contains(fnName, "bearer") {
			for _, seg := range strings.FieldsFunc(fnName, func(r rune) bool {
				return r == '_' || r == '-' || r == '.'
			}) {
				switch seg {
				case "state", "csrf", "nonce", "cookie", "pkce":
					return true
				}
			}
		}
	}
	return false
}

func (f *sourceFile) pyVerifyTokenDelegatesToWrapped(body *sitter.Node) bool {
	if body == nil {
		return false
	}
	delegates := false
	f.pythonSubtree(body, func(n *sitter.Node) bool {
		if n.Kind() != "call" {
			return false
		}
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			attr := f.text(fn.ChildByFieldName("attribute"))
			if attr == "verify_token" || attr == "verify_access_token" {
				delegates = true
				return true
			}
		}
		return false
	})
	return delegates
}

func (f *sourceFile) pyVerifyTokenUsesStaticSecretCompare(body *sitter.Node, env *scope) bool {
	if body == nil {
		return false
	}
	hasCompareDigest := false
	hasIntrospect := f.pyBodyHasIntrospectionCall(body, env)
	if hasIntrospect {
		return false
	}
	f.pythonSubtree(body, func(n *sitter.Node) bool {
		if n.Kind() != "call" {
			return false
		}
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return false
		}
		resolved := env.resolve(f.text(fn))
		if resolved == "" {
			resolved = f.text(fn)
		}
		if resolved == "hmac.compare_digest" || resolved == "secrets.compare_digest" ||
			strings.HasSuffix(resolved, ".compare_digest") || f.text(fn) == "compare_digest" {
			hasCompareDigest = true
			return true
		}
		return false
	})
	return hasCompareDigest
}

func (f *sourceFile) inspectPythonJWTDecode(n, fn, args *sitter.Node, env *scope) {
	if !f.isPyJWTDecode(n, fn, env) {
		return
	}
	if f.pyJWTDecodeIsNonBearer(n, args, env) {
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
	if f.pyVerifyTokenDelegatesToWrapped(body) || f.pyVerifyTokenUsesStaticSecretCompare(body, env) {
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
