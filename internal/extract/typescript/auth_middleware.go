package typescript

import (
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

type authValKind uint8

const (
	authValUnknown authValKind = iota
	authValHeader
	authValHeaderBytes
	authValSecret
	authValSecretBytes
	authValHeaderLen
	authValSecretLen
)

type authVal struct {
	kind          authValKind
	headerName    string
	secretKeys    map[string]bool
	secretLiteral bool
	nonEmpty      bool
}

func (v authVal) isHeader() bool {
	return v.kind == authValHeader || v.kind == authValHeaderBytes
}

func (v authVal) isSecret() bool {
	return v.kind == authValSecret || v.kind == authValSecretBytes
}

func (v authVal) isHeaderLen() bool { return v.kind == authValHeaderLen }
func (v authVal) isSecretLen() bool { return v.kind == authValSecretLen }

func mergeKeySets(dst map[string]bool, src map[string]bool) {
	if len(src) == 0 {
		return
	}
	if dst == nil {
		return
	}
	for k := range src {
		dst[k] = true
	}
}

func keysFromSet(in map[string]bool) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for k := range in {
		out[k] = true
	}
	return out
}

func (f *sourceFile) authParamName(p *sitter.Node) string {
	if p == nil {
		return ""
	}
	switch p.Kind() {
	case "identifier":
		return f.text(p)
	case "required_parameter", "optional_parameter":
		return f.authParamName(p.ChildByFieldName("pattern"))
	case "assignment_pattern", "object_assignment_pattern":
		return f.authParamName(p.ChildByFieldName("left"))
	case "rest_pattern":
		return f.authParamName(first(p))
	}
	return ""
}

func (f *sourceFile) authParamNames(fn *sitter.Node) []string {
	if fn == nil {
		return nil
	}
	if single := fn.ChildByFieldName("parameter"); single != nil {
		if name := f.authParamName(single); name != "" {
			return []string{name}
		}
	}
	var out []string
	for param := range children(fn.ChildByFieldName("parameters")) {
		if name := f.authParamName(param); name != "" {
			out = append(out, name)
		} else {
			out = append(out, "")
		}
	}
	return out
}

func (f *sourceFile) authFunctionIsAsync(fn *sitter.Node) bool {
	if fn == nil || fn.EndByte()-fn.StartByte() > 4096 {
		return true
	}
	return strings.HasPrefix(strings.TrimSpace(f.text(fn)), "async")
}

func (f *sourceFile) tsRequestHeaderRead(n *sitter.Node, reqParam string) (string, bool) {
	n = unwrapExpr(n)
	if n == nil || reqParam == "" {
		return "", false
	}
	acceptHeader := func(name string) (string, bool) {
		name = strings.ToLower(name)
		if name == "" || name == "origin" || name == "host" {
			return "", false
		}
		return name, true
	}
	isHeadersObject := func(obj *sitter.Node) bool {
		obj = unwrapExpr(obj)
		if kind(obj) != "member_expression" {
			return false
		}
		base := unwrapExpr(obj.ChildByFieldName("object"))
		return kind(base) == "identifier" && f.text(base) == reqParam && f.text(obj.ChildByFieldName("property")) == "headers"
	}
	switch kind(n) {
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) != "member_expression" {
			return "", false
		}
		if method := f.text(fn.ChildByFieldName("property")); method != "get" && method != "header" {
			return "", false
		}
		obj := unwrapExpr(fn.ChildByFieldName("object"))
		if kind(obj) != "identifier" || f.text(obj) != reqParam {
			return "", false
		}
		args := n.ChildByFieldName("arguments")
		firstArg := first(args)
		if firstArg == nil || childCount(args) > 2 {
			return "", false
		}
		if kind(firstArg) == "spread_element" {
			return "", false
		}
		lit := f.literal(firstArg)
		if lit == nil {
			return "", false
		}
		return acceptHeader(*lit)
	case "member_expression":
		if !isHeadersObject(n.ChildByFieldName("object")) {
			return "", false
		}
		prop := n.ChildByFieldName("property")
		if kind(prop) != "property_identifier" {
			return "", false
		}
		return acceptHeader(f.text(prop))
	case "subscript_expression":
		if !isHeadersObject(n.ChildByFieldName("object")) {
			return "", false
		}
		lit := f.literal(n.ChildByFieldName("index"))
		if lit == nil {
			return "", false
		}
		return acceptHeader(*lit)
	}
	return "", false
}

func (f *sourceFile) tsIsAbsentValue(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "null", "undefined":
		return true
	case "string":
		lit := f.literal(n)
		return lit != nil && *lit == ""
	}
	return false
}

func (f *sourceFile) tsIsNumericZero(n *sitter.Node) bool {
	n = unwrapExpr(n)
	return kind(n) == "number" && f.text(n) == "0"
}

func (f *sourceFile) authLocalSecretKey(v authVal, name string) authVal {
	if (v.kind == authValSecret || v.kind == authValSecretBytes) && !v.secretLiteral && len(v.secretKeys) == 0 {
		v.secretKeys = map[string]bool{name: true}
	}
	return v
}

func (f *sourceFile) classifyAuthValue(n *sitter.Node, locals map[string]authVal, reqParam string, env *scope, depth int, seen map[uintptr]bool) authVal {
	if n == nil || depth > 16 || n.EndByte()-n.StartByte() > 4096 || f.remaining < 0 {
		return authVal{}
	}
	n = unwrapExpr(n)
	if n == nil {
		return authVal{}
	}
	f.remaining--
	switch kind(n) {
	case "identifier":
		name := f.text(n)
		if locals != nil {
			if v, ok := locals[name]; ok {
				return v
			}
		}
		if env != nil {
			if b, ok := env.lookup(name); ok && b.constant != nil && (seen == nil || !seen[b.constant.Id()]) {
				nextSeen := make(map[uintptr]bool, len(seen)+1)
				for id := range seen {
					nextSeen[id] = true
				}
				nextSeen[b.constant.Id()] = true
				v := f.classifyAuthValue(b.constant, locals, reqParam, env, depth+1, nextSeen)
				if (v.kind == authValSecret || v.kind == authValSecretBytes) && !v.secretLiteral {
					v.secretKeys = map[string]bool{name: true}
				}
				return v
			}
		}
		return authVal{}
	case "string":
		if lit := f.literal(n); lit != nil && *lit != "" {
			return authVal{kind: authValSecret, secretLiteral: true, nonEmpty: true}
		}
		return authVal{}
	case "template_string":
		if lit := f.literal(n); lit != nil {
			if *lit != "" {
				return authVal{kind: authValSecret, secretLiteral: true, nonEmpty: true}
			}
			return authVal{}
		}
		hasLiteral, sawSecret, allSecret := false, false, true
		var keys map[string]bool
		for child := range children(n) {
			switch child.Kind() {
			case "string_fragment":
				if f.text(child) != "" {
					hasLiteral = true
				}
			case "escape_sequence":
				hasLiteral = true
			case "template_substitution":
				inner := first(child)
				v := f.classifyAuthValue(inner, locals, reqParam, env, depth+1, seen)
				if v.kind != authValSecret {
					allSecret = false
					continue
				}
				sawSecret = true
				if len(v.secretKeys) > 0 {
					if keys == nil {
						keys = make(map[string]bool)
					}
					mergeKeySets(keys, v.secretKeys)
				}
			}
		}
		if !sawSecret || !allSecret {
			return authVal{}
		}
		return authVal{kind: authValSecret, secretKeys: keys, nonEmpty: hasLiteral}
	case "call_expression":
		if name, ok := f.tsRequestHeaderRead(n, reqParam); ok {
			return authVal{kind: authValHeader, headerName: name}
		}
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" {
			object := unwrapExpr(fn.ChildByFieldName("object"))
			prop := f.text(fn.ChildByFieldName("property"))
			args := n.ChildByFieldName("arguments")
			if kind(object) == "identifier" && f.text(object) == "Buffer" && prop == "from" {
				firstArg := first(args)
				if firstArg == nil || kind(firstArg) == "spread_element" || childCount(args) > 2 {
					return authVal{}
				}
				inner := f.classifyAuthValue(firstArg, locals, reqParam, env, depth+1, seen)
				switch inner.kind {
				case authValHeader:
					inner.kind = authValHeaderBytes
					return inner
				case authValSecret:
					inner.kind = authValSecretBytes
					return inner
				}
				return authVal{}
			}
			switch prop {
			case "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString":
				if childCount(args) == 0 {
					return f.classifyAuthValue(object, locals, reqParam, env, depth+1, seen)
				}
			}
		}
		return authVal{}
	case "member_expression", "subscript_expression":
		if kind(n) == "member_expression" {
			if name, ok := f.tsRequestHeaderRead(n, reqParam); ok {
				return authVal{kind: authValHeader, headerName: name}
			}
			if f.text(n.ChildByFieldName("property")) == "length" {
				inner := f.classifyAuthValue(n.ChildByFieldName("object"), locals, reqParam, env, depth+1, seen)
				switch inner.kind {
				case authValHeader, authValHeaderBytes:
					inner.kind = authValHeaderLen
					return inner
				case authValSecret, authValSecretBytes:
					inner.kind = authValSecretLen
					inner.nonEmpty = false
					return inner
				}
				return authVal{}
			}
		} else {
			if name, ok := f.tsRequestHeaderRead(n, reqParam); ok {
				return authVal{kind: authValHeader, headerName: name}
			}
		}
		if f.isProcessEnvExpr(n) {
			return authVal{kind: authValSecret, secretKeys: map[string]bool{f.text(n): true}}
		}
		return authVal{}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op != "??" && op != "||" {
			return authVal{}
		}
		left := f.classifyAuthValue(n.ChildByFieldName("left"), locals, reqParam, env, depth+1, seen)
		right := unwrapExpr(n.ChildByFieldName("right"))
		rightLit := f.literal(right)
		switch {
		case left.isHeader():
			if right != nil && f.tsIsAbsentValue(right) {
				return left
			}
			return authVal{}
		case left.isSecret():
			if rightLit == nil || right == nil {
				// Buffer-local fallbacks must be string literals.
				if right != nil && (kind(right) == "string" || kind(right) == "template_string") {
					if lit := f.literal(right); lit != nil {
						rightLit = lit
					}
				}
				if rightLit == nil {
					return authVal{}
				}
			}
			if *rightLit != "" {
				left.nonEmpty = true
			}
			return left
		}
	}
	return authVal{}
}

func (f *sourceFile) updateAuthLocal(locals map[string]authVal, decl *sitter.Node, reqParam string, env *scope) {
	if locals == nil || decl == nil {
		return
	}
	name := decl.ChildByFieldName("name")
	if name == nil {
		name = decl.ChildByFieldName("left")
	}
	value := decl.ChildByFieldName("value")
	if value == nil {
		value = decl.ChildByFieldName("right")
	}
	if kind(name) != "identifier" {
		return
	}
	local := f.text(name)
	if value == nil {
		delete(locals, local)
		return
	}
	v := f.classifyAuthValue(value, locals, reqParam, env, 0, nil)
	v = f.authLocalSecretKey(v, local)
	locals[local] = v
}

func (f *sourceFile) applyAuthDeclarations(stmt *sitter.Node, locals map[string]authVal, reqParam string, env *scope) bool {
	if stmt == nil {
		return false
	}
	switch stmt.Kind() {
	case "lexical_declaration", "variable_declaration":
		for decl := range children(stmt) {
			if decl.Kind() == "variable_declarator" {
				f.updateAuthLocal(locals, decl, reqParam, env)
			}
		}
		return true
	case "expression_statement":
		inner := first(stmt)
		if inner != nil && (inner.Kind() == "assignment_expression" || inner.Kind() == "augmented_assignment_expression") {
			left := inner.ChildByFieldName("left")
			if kind(left) == "identifier" {
				f.updateAuthLocal(locals, inner, reqParam, env)
				return true
			}
		}
	case "comment":
		return true
	}
	return false
}

type authRejectProof struct {
	equalityMismatch bool
	lengthMismatch   bool
	timingFailure    bool
	emptySecret      bool
	needKeys         map[string]bool
	coveredKeys      map[string]bool
}

func (p *authRejectProof) addNeed(v authVal) {
	if v.secretLiteral || v.nonEmpty || len(v.secretKeys) == 0 {
		return
	}
	if p.needKeys == nil {
		p.needKeys = make(map[string]bool)
	}
	mergeKeySets(p.needKeys, v.secretKeys)
}

func (p *authRejectProof) addCovered(v authVal) {
	if len(v.secretKeys) == 0 {
		return
	}
	if p.coveredKeys == nil {
		p.coveredKeys = make(map[string]bool)
	}
	mergeKeySets(p.coveredKeys, v.secretKeys)
}

func (p authRejectProof) conj(other authRejectProof) authRejectProof {
	out := authRejectProof{
		equalityMismatch: p.equalityMismatch && other.equalityMismatch,
		lengthMismatch:   p.lengthMismatch && other.lengthMismatch,
		timingFailure:    p.timingFailure && other.timingFailure,
		emptySecret:      p.emptySecret && other.emptySecret,
	}
	if len(p.needKeys) > 0 || len(other.needKeys) > 0 {
		out.needKeys = make(map[string]bool)
		mergeKeySets(out.needKeys, p.needKeys)
		mergeKeySets(out.needKeys, other.needKeys)
	}
	if len(p.coveredKeys) > 0 || len(other.coveredKeys) > 0 {
		out.coveredKeys = make(map[string]bool)
		mergeKeySets(out.coveredKeys, p.coveredKeys)
		mergeKeySets(out.coveredKeys, other.coveredKeys)
	}
	return out
}

func (p authRejectProof) disj(other authRejectProof) authRejectProof {
	out := authRejectProof{
		equalityMismatch: p.equalityMismatch || other.equalityMismatch,
		lengthMismatch:   p.lengthMismatch || other.lengthMismatch,
		timingFailure:    p.timingFailure || other.timingFailure,
		emptySecret:      p.emptySecret || other.emptySecret,
	}
	if len(p.needKeys) > 0 || len(other.needKeys) > 0 {
		out.needKeys = make(map[string]bool)
		mergeKeySets(out.needKeys, p.needKeys)
		mergeKeySets(out.needKeys, other.needKeys)
	}
	if len(p.coveredKeys) > 0 || len(other.coveredKeys) > 0 {
		out.coveredKeys = make(map[string]bool)
		mergeKeySets(out.coveredKeys, p.coveredKeys)
		mergeKeySets(out.coveredKeys, other.coveredKeys)
	}
	return out
}

func (f *sourceFile) isTimingSafeEqualCall(call *sitter.Node, env *scope) bool {
	if call == nil || kind(call) != "call_expression" {
		return false
	}
	fn := unwrapExpr(call.ChildByFieldName("function"))
	if kind(fn) == "identifier" && f.text(fn) == "timingSafeEqual" {
		return true
	}
	if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "timingSafeEqual" {
		return true
	}
	if env != nil {
		ref := f.reference(fn, env)
		if strings.HasSuffix(ref.qualified, ".timingSafeEqual") || ref.qualified == "timingSafeEqual" {
			return true
		}
	}
	return false
}

func (f *sourceFile) timingSafeEqualArgs(call *sitter.Node, locals map[string]authVal, reqParam string, env *scope, envForRef *scope) (authVal, authVal, bool) {
	if !f.isTimingSafeEqualCall(call, envForRef) {
		return authVal{}, authVal{}, false
	}
	args := call.ChildByFieldName("arguments")
	a0, a1 := first(args), nth(args, 1)
	if a0 == nil || a1 == nil || nth(args, 2) != nil {
		return authVal{}, authVal{}, false
	}
	if kind(a0) == "spread_element" || kind(a1) == "spread_element" {
		return authVal{}, authVal{}, false
	}
	if f.text(a0) == f.text(a1) {
		return authVal{}, authVal{}, false
	}
	v0 := f.classifyAuthValue(a0, locals, reqParam, env, 0, nil)
	v1 := f.classifyAuthValue(a1, locals, reqParam, env, 0, nil)
	if v0.isHeader() && v1.isSecret() {
		return v0, v1, true
	}
	if v1.isHeader() && v0.isSecret() {
		return v1, v0, true
	}
	return authVal{}, authVal{}, false
}

func (f *sourceFile) authRejectConditionProof(n *sitter.Node, locals map[string]authVal, reqParam string, env *scope, negated bool, depth int) authRejectProof {
	if n == nil || depth > 16 {
		return authRejectProof{}
	}
	n = unwrapExpr(n)
	if n == nil {
		return authRejectProof{}
	}
	switch n.Kind() {
	case "unary_expression":
		if f.text(n.ChildByFieldName("operator")) == "!" {
			return f.authRejectConditionProof(n.ChildByFieldName("argument"), locals, reqParam, env, !negated, depth+1)
		}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		left := f.authRejectConditionProof(n.ChildByFieldName("left"), locals, reqParam, env, negated, depth+1)
		right := f.authRejectConditionProof(n.ChildByFieldName("right"), locals, reqParam, env, negated, depth+1)
		switch op {
		case "||":
			if negated {
				return left.conj(right)
			}
			return left.disj(right)
		case "&&":
			if negated {
				return left.disj(right)
			}
			return left.conj(right)
		case "!==", "!=", "===", "==":
			eq := op == "===" || op == "=="
			if negated {
				eq = !eq
			}
			leftExpr, rightExpr := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if eq {
				// Rejecting on equality is only a fail-closed empty-secret check.
				lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
				rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
				checkEmpty := func(secret authVal, lit *sitter.Node) bool {
					if !secret.isSecretLen() && secret.kind != authValSecret {
						return false
					}
					if f.tsIsNumericZero(lit) {
						proof := authRejectProof{emptySecret: true}
						proof.addCovered(secret)
						return true
					}
					if f.tsIsAbsentValue(lit) && secret.kind == authValSecret {
						proof := authRejectProof{emptySecret: true}
						proof.addCovered(secret)
						return true
					}
					return false
				}
				if checkEmpty(lv, rightExpr) || checkEmpty(rv, leftExpr) {
					proof := authRejectProof{emptySecret: true}
					if checkEmpty(lv, rightExpr) {
						proof.addCovered(lv)
					}
					if checkEmpty(rv, leftExpr) {
						proof.addCovered(rv)
					}
					return proof
				}
				return authRejectProof{}
			}
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			switch {
			case (lv.isHeader() && rv.isSecret()) || (rv.isHeader() && lv.isSecret()):
				secret := rv
				if rv.isHeader() {
					secret = lv
				}
				proof := authRejectProof{equalityMismatch: true}
				proof.addNeed(secret)
				return proof
			case (lv.isHeaderLen() && rv.isSecretLen()) || (rv.isHeaderLen() && lv.isSecretLen()):
				secret := rv
				if rv.isHeaderLen() {
					secret = lv
				}
				proof := authRejectProof{lengthMismatch: true}
				proof.addNeed(secret)
				return proof
			}
			return authRejectProof{}
		}
	case "call_expression":
		if f.isTimingSafeEqualCall(n, env) {
			if !negated {
				return authRejectProof{}
			}
			_, secret, ok := f.timingSafeEqualArgs(n, locals, reqParam, env, env)
			if !ok {
				return authRejectProof{}
			}
			proof := authRejectProof{timingFailure: true}
			proof.addNeed(secret)
			return proof
		}
	case "identifier":
		if negated {
			v := f.classifyAuthValue(n, locals, reqParam, env, 0, nil)
			if v.isSecret() {
				proof := authRejectProof{emptySecret: true}
				proof.addCovered(v)
				return proof
			}
		}
	case "member_expression":
		if negated {
			v := f.classifyAuthValue(n, locals, reqParam, env, 0, nil)
			if v.isSecret() || v.isSecretLen() {
				proof := authRejectProof{emptySecret: true}
				proof.addCovered(v)
				return proof
			}
		}
	}
	return authRejectProof{}
}

func (p authRejectProof) accepts() bool {
	if len(p.needKeys) > 0 {
		for key := range p.needKeys {
			if p.coveredKeys == nil || !p.coveredKeys[key] {
				return false
			}
		}
	}
	return p.equalityMismatch || p.timingFailure
}

func (f *sourceFile) containsContinuationCall(n, owner *sitter.Node, nextParam string, env *scope, depth int) bool {
	if n == nil || depth > 64 {
		return false
	}
	if isFunction(n) && n.Id() != owner.Id() {
		return false
	}
	if kind(n) == "call_expression" {
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "identifier" {
			name := f.text(fn)
			ok := nextParam != "" && name == nextParam
			if env != nil {
				if b, found := env.lookup(name); found && b.graphOwner != 0 {
					ok = b.graphOwner == owner.Id() && b.graphSlot.Position == 3
				}
			}
			if ok {
				return true
			}
		}
	}
	for child := range children(n) {
		if f.containsContinuationCall(child, owner, nextParam, env, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) seedOuterMiddlewareSecrets(locals map[string]authVal, fn *sitter.Node, env *scope) {
	if env == nil {
		return
	}
	for s := env.parent; s != nil; s = s.parent {
		for name, b := range s.names {
			if name == "" || b.graphOwner == 0 || b.graphOwner == fn.Id() || b.graphSlot.Position <= 0 {
				continue
			}
			if _, exists := locals[name]; exists {
				continue
			}
			locals[name] = authVal{
				kind:       authValSecret,
				secretKeys: map[string]bool{name: true},
				nonEmpty:   true,
			}
		}
	}
}

func (f *sourceFile) provenMiddlewareAuthFunction(fn *sitter.Node, env *scope) bool {
	if fn == nil {
		return false
	}
	params := f.authParamNames(fn)
	if len(params) < 3 || params[0] == "" || params[1] == "" || params[2] == "" {
		return false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return false
	}
	locals := make(map[string]authVal)
	f.seedOuterMiddlewareSecrets(locals, fn, env)
	var guard *sitter.Node
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		if kind(stmt) == "if_statement" {
			guard = stmt
			break
		}
		if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
			return false
		}
	}
	if guard == nil || guard.ChildByFieldName("alternative") != nil {
		return false
	}
	proof := f.authRejectConditionProof(guard.ChildByFieldName("condition"), locals, params[0], env, false, 0)
	if !proof.accepts() {
		return false
	}
	if !f.rejectsAuthentication(guard.ChildByFieldName("consequence"), fn, env) {
		return false
	}
	for stmt := guard.NextNamedSibling(); stmt != nil; stmt = stmt.NextNamedSibling() {
		if kind(stmt) == "comment" {
			continue
		}
		if kind(stmt) == "return_statement" {
			return f.containsContinuationCall(stmt, fn, params[2], env, 0)
		}
		if kind(stmt) == "throw_statement" {
			return false
		}
		if f.containsContinuationCall(stmt, fn, params[2], env, 0) {
			return true
		}
	}
	return false
}

func (f *sourceFile) provenAuthFactoryFunction(fn *sitter.Node, env *scope) bool {
	if fn == nil || f.authFunctionIsAsync(fn) {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	if kind(body) != "statement_block" {
		inner := unwrapExpr(body)
		if !isFunction(inner) {
			return false
		}
		if f.authMiddlewareFns[inner.Id()] {
			return true
		}
		return f.provenMiddlewareAuthFunction(inner, env)
	}
	locals := make(map[string]funcNodeBinding)
	var returned *sitter.Node
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		switch kind(stmt) {
		case "lexical_declaration", "variable_declaration":
			for decl := range children(stmt) {
				if kind(decl) != "variable_declarator" {
					continue
				}
				name := decl.ChildByFieldName("name")
				value := unwrapExpr(decl.ChildByFieldName("value"))
				if kind(name) == "identifier" && isFunction(value) {
					locals[f.text(name)] = funcNodeBinding{node: value}
				}
			}
		case "function_declaration":
			name := stmt.ChildByFieldName("name")
			if kind(name) == "identifier" {
				locals[f.text(name)] = funcNodeBinding{node: stmt}
			}
		case "return_statement":
			if returned != nil {
				return false
			}
			expr := unwrapExpr(first(stmt))
			if expr == nil {
				return false
			}
			if kind(expr) == "identifier" {
				if b, ok := locals[f.text(expr)]; ok {
					expr = b.node
				} else {
					return false
				}
			}
			if !isFunction(expr) {
				return false
			}
			returned = expr
		default:
			return false
		}
	}
	if returned == nil {
		return false
	}
	if f.authMiddlewareFns[returned.Id()] {
		return true
	}
	return f.provenMiddlewareAuthFunction(returned, env)
}

type funcNodeBinding struct {
	node *sitter.Node
}

type authSuccessProof struct {
	headerCompared bool
	requiredKeys   map[string]bool
	comparedKeys   map[string]bool
}

func (p *authSuccessProof) merge(other authSuccessProof) {
	p.headerCompared = p.headerCompared || other.headerCompared
	if len(other.requiredKeys) > 0 {
		if p.requiredKeys == nil {
			p.requiredKeys = make(map[string]bool)
		}
		mergeKeySets(p.requiredKeys, other.requiredKeys)
	}
	if len(other.comparedKeys) > 0 {
		if p.comparedKeys == nil {
			p.comparedKeys = make(map[string]bool)
		}
		mergeKeySets(p.comparedKeys, other.comparedKeys)
	}
}

func (p authSuccessProof) satisfied() bool {
	if !p.headerCompared {
		return false
	}
	for key := range p.comparedKeys {
		if p.requiredKeys == nil || !p.requiredKeys[key] {
			return false
		}
	}
	return true
}

func (f *sourceFile) secretTruthyProof(n *sitter.Node, locals map[string]authVal, reqParam string, env *scope) (authSuccessProof, bool) {
	v := f.classifyAuthValue(n, locals, reqParam, env, 0, nil)
	if !v.isSecret() && !v.isSecretLen() {
		return authSuccessProof{}, false
	}
	proof := authSuccessProof{}
	if len(v.secretKeys) > 0 {
		proof.requiredKeys = keysFromSet(v.secretKeys)
	}
	return proof, true
}

func (f *sourceFile) authSuccessExprProof(n *sitter.Node, locals map[string]authVal, reqParam string, env *scope, depth int) (authSuccessProof, bool) {
	if n == nil || depth > 16 {
		return authSuccessProof{}, false
	}
	n = unwrapExpr(n)
	if n == nil {
		return authSuccessProof{}, false
	}
	switch n.Kind() {
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "identifier" && f.text(fn) == "Boolean" {
			args := n.ChildByFieldName("arguments")
			if childCount(args) == 1 && kind(first(args)) != "spread_element" {
				return f.authSuccessExprProof(first(args), locals, reqParam, env, depth+1)
			}
			return authSuccessProof{}, false
		}
		if f.isTimingSafeEqualCall(n, env) {
			_, secret, ok := f.timingSafeEqualArgs(n, locals, reqParam, env, env)
			if !ok {
				return authSuccessProof{}, false
			}
			proof := authSuccessProof{headerCompared: true}
			if !secret.secretLiteral && len(secret.secretKeys) > 0 {
				proof.comparedKeys = keysFromSet(secret.secretKeys)
			}
			return proof, true
		}
		return authSuccessProof{}, false
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		switch op {
		case "&&":
			leftProof, leftOK := f.authSuccessExprProof(n.ChildByFieldName("left"), locals, reqParam, env, depth+1)
			if !leftOK {
				if p, ok := f.secretTruthyProof(n.ChildByFieldName("left"), locals, reqParam, env); ok {
					leftProof, leftOK = p, true
				}
			}
			rightProof, rightOK := f.authSuccessExprProof(n.ChildByFieldName("right"), locals, reqParam, env, depth+1)
			if !rightOK {
				if p, ok := f.secretTruthyProof(n.ChildByFieldName("right"), locals, reqParam, env); ok {
					rightProof, rightOK = p, true
				}
			}
			if !leftOK || !rightOK {
				return authSuccessProof{}, false
			}
			leftProof.merge(rightProof)
			return leftProof, true
		case "||", "??":
			return authSuccessProof{}, false
		case "===", "==":
			leftExpr, rightExpr := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			if (lv.isHeaderLen() && rv.isSecretLen()) || (rv.isHeaderLen() && lv.isSecretLen()) {
				return authSuccessProof{}, true
			}
			var secret authVal
			switch {
			case lv.kind == authValHeader && rv.isSecret():
				secret = rv
			case rv.kind == authValHeader && lv.isSecret():
				secret = lv
			default:
				return authSuccessProof{}, false
			}
			if f.text(leftExpr) == f.text(rightExpr) {
				return authSuccessProof{}, false
			}
			proof := authSuccessProof{headerCompared: true}
			if !secret.secretLiteral && len(secret.secretKeys) > 0 {
				proof.comparedKeys = keysFromSet(secret.secretKeys)
			}
			return proof, true
		case "!==", "!=":
			leftExpr, rightExpr := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			failWhenFalse := func(v authVal, other *sitter.Node) (authSuccessProof, bool) {
				if v.isSecret() && f.tsIsAbsentValue(other) {
					if v.nonEmpty {
						return authSuccessProof{}, true
					}
					proof := authSuccessProof{}
					if len(v.secretKeys) > 0 {
						proof.requiredKeys = keysFromSet(v.secretKeys)
					}
					return proof, true
				}
				if v.isSecretLen() && f.tsIsNumericZero(other) {
					proof := authSuccessProof{}
					if len(v.secretKeys) > 0 {
						proof.requiredKeys = keysFromSet(v.secretKeys)
					}
					return proof, true
				}
				return authSuccessProof{}, false
			}
			if proof, ok := failWhenFalse(lv, rightExpr); ok {
				return proof, true
			}
			if proof, ok := failWhenFalse(rv, leftExpr); ok {
				return proof, true
			}
			return authSuccessProof{}, false
		case ">", ">=":
			leftExpr, rightExpr := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			if (lv.isSecretLen() && f.tsIsNumericZero(rightExpr)) || (rv.isSecretLen() && f.tsIsNumericZero(leftExpr)) {
				secret := lv
				if !lv.isSecretLen() {
					secret = rv
				}
				proof := authSuccessProof{}
				if len(secret.secretKeys) > 0 {
					proof.requiredKeys = keysFromSet(secret.secretKeys)
				}
				return proof, true
			}
		}
		return authSuccessProof{}, false
	case "ternary_expression":
		cond := n.ChildByFieldName("condition")
		consequence := n.ChildByFieldName("consequence")
		alternative := unwrapExpr(n.ChildByFieldName("alternative"))
		if alternative == nil || kind(alternative) != "false" {
			return authSuccessProof{}, false
		}
		condProof, ok := f.authSuccessExprProof(cond, locals, reqParam, env, depth+1)
		if !ok {
			condProof, ok = f.secretTruthyProof(cond, locals, reqParam, env)
		}
		if !ok {
			return authSuccessProof{}, false
		}
		bodyProof, ok := f.authSuccessExprProof(consequence, locals, reqParam, env, depth+1)
		if !ok {
			return authSuccessProof{}, false
		}
		condProof.merge(bodyProof)
		return condProof, true
	case "identifier", "member_expression", "subscript_expression", "template_string", "string":
		return f.secretTruthyProof(n, locals, reqParam, env)
	}
	return authSuccessProof{}, false
}

func (f *sourceFile) tsReturnBoolLiteral(stmt *sitter.Node, want bool) bool {
	if kind(stmt) == "statement_block" && childCount(stmt) == 1 {
		stmt = first(stmt)
	}
	if kind(stmt) != "return_statement" {
		return false
	}
	expr := unwrapExpr(first(stmt))
	if expr == nil {
		return false
	}
	if want {
		return kind(expr) == "true"
	}
	return kind(expr) == "false"
}

func (f *sourceFile) earlyFailureToSuccessProof(cond *sitter.Node, locals map[string]authVal, reqParam string, env *scope) (authSuccessProof, bool) {
	cond = unwrapExpr(cond)
	if cond == nil {
		return authSuccessProof{}, false
	}
	if kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!" {
		arg := cond.ChildByFieldName("argument")
		v := f.classifyAuthValue(arg, locals, reqParam, env, 0, nil)
		if v.isSecret() || v.isSecretLen() {
			proof := authSuccessProof{}
			if len(v.secretKeys) > 0 {
				proof.requiredKeys = keysFromSet(v.secretKeys)
			}
			return proof, true
		}
		if f.isTimingSafeEqualCall(arg, env) {
			_, secret, ok := f.timingSafeEqualArgs(arg, locals, reqParam, env, env)
			if !ok {
				return authSuccessProof{}, false
			}
			proof := authSuccessProof{headerCompared: true}
			if !secret.secretLiteral && len(secret.secretKeys) > 0 {
				proof.comparedKeys = keysFromSet(secret.secretKeys)
			}
			return proof, true
		}
		return authSuccessProof{}, false
	}
	if kind(cond) == "binary_expression" {
		op := f.text(cond.ChildByFieldName("operator"))
		leftExpr, rightExpr := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		switch op {
		case "!==", "!=":
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			var secret authVal
			switch {
			case lv.isHeader() && rv.isSecret():
				secret = rv
			case rv.isHeader() && lv.isSecret():
				secret = lv
			default:
				// `expected.length === 0`-style early auth-empty check.
				if (lv.isSecretLen() && f.tsIsNumericZero(rightExpr)) || (rv.isSecretLen() && f.tsIsNumericZero(leftExpr)) {
					secret = rv
					if lv.isSecretLen() {
						secret = lv
					}
					proof := authSuccessProof{}
					if len(secret.secretKeys) > 0 {
						proof.requiredKeys = keysFromSet(secret.secretKeys)
					}
					return proof, true
				}
				return authSuccessProof{}, false
			}
			proof := authSuccessProof{headerCompared: true}
			if !secret.secretLiteral && len(secret.secretKeys) > 0 {
				proof.comparedKeys = keysFromSet(secret.secretKeys)
			}
			return proof, true
		case "===", "==":
			lv := f.classifyAuthValue(leftExpr, locals, reqParam, env, 0, nil)
			rv := f.classifyAuthValue(rightExpr, locals, reqParam, env, 0, nil)
			secretEmpty := func(v authVal, other *sitter.Node) (authSuccessProof, bool) {
				if v.isSecretLen() && f.tsIsNumericZero(other) {
					proof := authSuccessProof{}
					if len(v.secretKeys) > 0 {
						proof.requiredKeys = keysFromSet(v.secretKeys)
					}
					return proof, true
				}
				if v.isSecret() && f.tsIsAbsentValue(other) {
					proof := authSuccessProof{}
					if len(v.secretKeys) > 0 {
						proof.requiredKeys = keysFromSet(v.secretKeys)
					}
					return proof, true
				}
				return authSuccessProof{}, false
			}
			if proof, ok := secretEmpty(lv, rightExpr); ok {
				return proof, true
			}
			if proof, ok := secretEmpty(rv, leftExpr); ok {
				return proof, true
			}
		}
	}
	return authSuccessProof{}, false
}

func (f *sourceFile) provenAuthSuccessFunction(fn *sitter.Node, initialLocals map[string]authVal, reqParam string, env *scope) bool {
	if fn == nil || f.authFunctionIsAsync(fn) {
		return false
	}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	locals := make(map[string]authVal, len(initialLocals))
	for k, v := range initialLocals {
		locals[k] = v
	}
	if kind(body) != "statement_block" {
		proof, ok := f.authSuccessExprProof(body, locals, reqParam, env, 0)
		return ok && proof.satisfied()
	}
	var accumulated authSuccessProof
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		if f.applyAuthDeclarations(stmt, locals, reqParam, env) {
			continue
		}
		switch kind(stmt) {
		case "if_statement":
			if stmt.ChildByFieldName("alternative") != nil {
				return false
			}
			consequence := stmt.ChildByFieldName("consequence")
			if !f.tsReturnBoolLiteral(consequence, false) {
				return false
			}
			proof, ok := f.earlyFailureToSuccessProof(stmt.ChildByFieldName("condition"), locals, reqParam, env)
			if !ok {
				return false
			}
			accumulated.merge(proof)
		case "return_statement":
			expr := unwrapExpr(first(stmt))
			if expr == nil {
				return false
			}
			if kind(expr) == "false" {
				return false
			}
			if kind(expr) != "true" {
				proof, ok := f.authSuccessExprProof(expr, locals, reqParam, env, 0)
				if !ok {
					return false
				}
				accumulated.merge(proof)
			}
			return accumulated.satisfied()
		default:
			return false
		}
	}
	return false
}

func (f *sourceFile) provenRequestAuthPredicate(helper *sitter.Node, reqParam string, env *scope) bool {
	if helper == nil || f.authFunctionIsAsync(helper) {
		return false
	}
	params := f.authParamNames(helper)
	if len(params) == 0 || params[0] == "" {
		return false
	}
	return f.provenAuthSuccessFunction(helper, map[string]authVal{}, params[0], env)
}

func (f *sourceFile) provenInlineRouteAuthGuard(fn *sitter.Node, env *scope) bool {
	if fn == nil || env == nil {
		return false
	}
	params := f.authParamNames(fn)
	if len(params) < 2 || params[0] == "" {
		return false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return false
	}
	locals := make(map[string]authVal)
	var guard *sitter.Node
	var helperCall *sitter.Node
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		if kind(stmt) == "if_statement" {
			guard = stmt
			break
		}
		if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
			return false
		}
	}
	if guard == nil || guard.ChildByFieldName("alternative") != nil {
		return false
	}
	cond := unwrapExpr(guard.ChildByFieldName("condition"))
	if cond == nil {
		return false
	}
	if kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!" {
		helperCall = unwrapExpr(cond.ChildByFieldName("argument"))
	} else if kind(cond) == "binary_expression" {
		op := f.text(cond.ChildByFieldName("operator"))
		left, right := unwrapExpr(cond.ChildByFieldName("left")), unwrapExpr(cond.ChildByFieldName("right"))
		switch {
		case (op == "===" || op == "==") && kind(right) == "false":
			helperCall = left
		case (op == "===" || op == "==") && kind(left) == "false":
			helperCall = right
		}
	}
	if kind(helperCall) != "call_expression" {
		return false
	}
	callee := unwrapExpr(helperCall.ChildByFieldName("function"))
	if kind(callee) != "identifier" {
		return false
	}
	helper := f.reference(callee, env).handler
	if helper == nil {
		return false
	}
	args := helperCall.ChildByFieldName("arguments")
	firstArg := unwrapExpr(first(args))
	if firstArg == nil || childCount(args) != 1 || kind(firstArg) != "identifier" {
		return false
	}
	argBinding := f.reference(firstArg, env)
	if argBinding.paramOwner != fn.Id() || argBinding.public != "" {
		return false
	}
	helperParams := f.authParamNames(helper)
	if len(helperParams) != 1 || helperParams[0] == "" {
		return false
	}
	if !f.provenRequestAuthPredicate(helper, helperParams[0], env) {
		return false
	}
	return f.rejectsAuthentication(guard.ChildByFieldName("consequence"), fn, env)
}

// analyzeTransportAuthFunction records structural auth middleware proofs for a
// function node after its body has been walked so all local bindings exist.
func (f *sourceFile) analyzeTransportAuthFunction(fn *sitter.Node, env *scope) {
	if fn == nil {
		return
	}
	if f.authMiddlewareFns == nil {
		f.authMiddlewareFns = make(map[uintptr]bool)
	}
	if f.authFactoryFns == nil {
		f.authFactoryFns = make(map[uintptr]bool)
	}
	if f.knownAuthFns == nil {
		f.knownAuthFns = make(map[uintptr]bool)
	}
	if f.authMiddlewareFns[fn.Id()] || f.authFactoryFns[fn.Id()] || f.knownAuthFns[fn.Id()] {
		return
	}
	if f.provenMiddlewareAuthFunction(fn, env) {
		f.authMiddlewareFns[fn.Id()] = true
		f.knownAuthFns[fn.Id()] = true
		f.transports.Options(fn.Id()).Auth = true
		return
	}
	if f.provenAuthFactoryFunction(fn, env) {
		f.authFactoryFns[fn.Id()] = true
		f.knownAuthFns[fn.Id()] = true
		return
	}
	if f.provenInlineRouteAuthGuard(fn, env) {
		f.transports.Options(fn.Id()).Auth = true
	}
	f.knownAuthFns[fn.Id()] = true
}

type transportGuardedMiddleware struct {
	prefix string
	scope  uintptr
}

func (f *sourceFile) tsIsRequestURLExpr(n *sitter.Node, reqParam string, urlVars map[string]bool) bool {
	n = unwrapExpr(n)
	if n == nil || reqParam == "" {
		return false
	}
	switch kind(n) {
	case "identifier":
		return urlVars[f.text(n)]
	case "member_expression":
		obj := unwrapExpr(n.ChildByFieldName("object"))
		if kind(obj) != "identifier" || f.text(obj) != reqParam {
			return false
		}
		switch f.text(n.ChildByFieldName("property")) {
		case "url", "originalUrl", "path":
			return true
		}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op != "||" && op != "??" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		isString := func(e *sitter.Node) bool {
			u := unwrapExpr(e)
			if kind(u) != "string" && kind(u) != "template_string" {
				return false
			}
			return f.literal(u) != nil
		}
		return (f.tsIsRequestURLExpr(left, reqParam, urlVars) && (f.tsIsRequestURLExpr(right, reqParam, urlVars) || isString(right))) ||
			(isString(left) && f.tsIsRequestURLExpr(right, reqParam, urlVars))
	case "string", "template_string":
		return f.literal(n) != nil
	}
	return false
}

func tsGuardPathCovers(prefix, target string) bool {
	if !strings.HasPrefix(prefix, "/") || !strings.HasPrefix(target, "/") {
		return false
	}
	if prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(target, prefix)
	}
	return target == prefix || strings.HasPrefix(target, prefix+"/")
}

func (f *sourceFile) tsReturnsContinuation(stmt *sitter.Node, nextParam string) bool {
	if kind(stmt) == "statement_block" {
		if childCount(stmt) != 1 {
			return false
		}
		stmt = first(stmt)
	}
	if kind(stmt) != "return_statement" {
		return false
	}
	expr := unwrapExpr(first(stmt))
	if kind(expr) != "call_expression" {
		return false
	}
	callee := unwrapExpr(expr.ChildByFieldName("function"))
	if kind(callee) != "identifier" || f.text(callee) != nextParam {
		return false
	}
	args := expr.ChildByFieldName("arguments")
	return first(args) == nil
}

func (f *sourceFile) middlewareFunctionNode(arg *sitter.Node, env *scope) *sitter.Node {
	u := unwrapExpr(arg)
	if u == nil {
		return nil
	}
	switch kind(u) {
	case "arrow_function", "function_expression", "function_declaration":
		return u
	case "identifier", "member_expression":
		b := f.reference(u, env)
		if b.handler != nil {
			return b.handler
		}
		if b.constant != nil && isFunction(unwrapExpr(b.constant)) {
			return unwrapExpr(b.constant)
		}
	}
	return nil
}

// tsMiddlewareGuardPrefix proves an unconditional top-level early-return path
// guard for a middleware that bypasses non-matching paths via next().
func (f *sourceFile) tsMiddlewareGuardPrefix(fn *sitter.Node) (string, bool) {
	if fn == nil {
		return "", false
	}
	params := f.authParamNames(fn)
	if len(params) < 3 || params[0] == "" || params[2] == "" {
		return "", false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return "", false
	}
	urlVars := make(map[string]bool)
	for stmt := range children(body) {
		switch kind(stmt) {
		case "comment":
			continue
		case "lexical_declaration", "variable_declaration":
			for decl := range children(stmt) {
				if kind(decl) != "variable_declarator" {
					continue
				}
				name := decl.ChildByFieldName("name")
				if kind(name) != "identifier" {
					continue
				}
				value := decl.ChildByFieldName("value")
				if value != nil && f.tsIsRequestURLExpr(value, params[0], urlVars) {
					urlVars[f.text(name)] = true
				} else {
					delete(urlVars, f.text(name))
				}
			}
		case "if_statement":
			if stmt.ChildByFieldName("alternative") != nil {
				return "", false
			}
			cond := unwrapExpr(stmt.ChildByFieldName("condition"))
			if kind(cond) != "unary_expression" || f.text(cond.ChildByFieldName("operator")) != "!" {
				return "", false
			}
			call := unwrapExpr(cond.ChildByFieldName("argument"))
			if kind(call) != "call_expression" {
				return "", false
			}
			callee := unwrapExpr(call.ChildByFieldName("function"))
			if kind(callee) != "member_expression" || f.text(callee.ChildByFieldName("property")) != "startsWith" {
				return "", false
			}
			if !f.tsIsRequestURLExpr(callee.ChildByFieldName("object"), params[0], urlVars) {
				return "", false
			}
			args := call.ChildByFieldName("arguments")
			firstArg := first(args)
			if firstArg == nil || childCount(args) != 1 || kind(firstArg) == "spread_element" {
				return "", false
			}
			prefix := f.literal(firstArg)
			if prefix == nil || *prefix == "" || !strings.HasPrefix(*prefix, "/") {
				return "", false
			}
			if !f.tsReturnsContinuation(stmt.ChildByFieldName("consequence"), params[2]) {
				return "", false
			}
			return *prefix, true
		default:
			return "", false
		}
	}
	return "", false
}

func (f *sourceFile) authCallArgsLiteral(call *sitter.Node) bool {
	if call == nil || kind(call) != "call_expression" {
		return false
	}
	args := call.ChildByFieldName("arguments")
	count := 0
	for arg := range children(args) {
		count++
		if count > 8 {
			return false
		}
		u := unwrapExpr(arg)
		switch kind(u) {
		case "string":
			lit := f.literal(u)
			if lit == nil || *lit == "" {
				return false
			}
		case "template_string":
			lit := f.literal(u)
			if lit == nil || *lit == "" {
				return false
			}
		case "number":
			if f.text(u) == "0" {
				return false
			}
		case "true":
		case "unary_expression":
			op := unwrapExpr(u.ChildByFieldName("operator"))
			operand := unwrapExpr(u.ChildByFieldName("argument"))
			if op == nil || (f.text(op) != "-" && f.text(op) != "+") || kind(operand) != "number" || f.text(operand) == "0" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
