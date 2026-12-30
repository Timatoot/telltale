package typescript

import (
	"bytes"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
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

func (f *sourceFile) bindingHandler(b binding) *sitter.Node {
	if b.handler != nil {
		return b.handler
	}
	if b.constant != nil {
		if fn := unwrapExpr(b.constant); isFunction(fn) {
			return fn
		}
	}
	return nil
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

// tsCallAwaited reports whether call is directly awaited (possibly wrapped in
// parentheses or type/assertion nodes).
func tsCallAwaited(call *sitter.Node) bool {
	for p := call.Parent(); p != nil; p = p.Parent() {
		switch p.Kind() {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
			continue
		case "await_expression":
			return true
		default:
			return false
		}
	}
	return false
}

// tsUnwrapAwait strips a directly awaited expression wrapper.
func tsUnwrapAwait(n *sitter.Node) (*sitter.Node, bool) {
	n = unwrapExpr(n)
	if kind(n) == "await_expression" {
		return unwrapExpr(first(n)), true
	}
	return n, false
}

// tsHeaderContainer reports whether node is a request (or Hono context)
// headers receiver rooted at reqParam.
func (f *sourceFile) tsHeaderContainer(n *sitter.Node, reqParam string) bool {
	if reqParam == "" {
		return false
	}
	n = unwrapExpr(n)
	for depth := 0; depth < 4 && n != nil; depth++ {
		switch kind(n) {
		case "identifier":
			return f.text(n) == reqParam
		case "member_expression":
			prop := f.text(n.ChildByFieldName("property"))
			if prop != "headers" && prop != "req" {
				return false
			}
			n = unwrapExpr(n.ChildByFieldName("object"))
		default:
			return false
		}
	}
	return false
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
		if f.text(obj.ChildByFieldName("property")) != "headers" {
			return false
		}
		base := unwrapExpr(obj.ChildByFieldName("object"))
		return kind(base) == "identifier" && f.text(base) == reqParam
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
		if !f.tsHeaderContainer(fn.ChildByFieldName("object"), reqParam) {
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

// tsStringNormalizationCall returns the receiver of a no-argument string
// normalization call such as value.trim() or value.toLowerCase().
func (f *sourceFile) tsStringNormalizationCall(n *sitter.Node) (*sitter.Node, bool) {
	n = unwrapExpr(n)
	if kind(n) != "call_expression" {
		return nil, false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) != "member_expression" {
		return nil, false
	}
	switch f.text(fn.ChildByFieldName("property")) {
	case "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString":
	default:
		return nil, false
	}
	args := n.ChildByFieldName("arguments")
	if args != nil && childCount(args) != 0 {
		return nil, false
	}
	return unwrapExpr(fn.ChildByFieldName("object")), true
}

// tsAuthTokenSplitBase returns the header expression backing a Bearer token
// extracted by header.split(" ")[1] or header.split(...).at(1).
func (f *sourceFile) tsAuthTokenSplitBase(n *sitter.Node) (*sitter.Node, bool) {
	n = unwrapExpr(n)
	isTokenIndex := func(idx *sitter.Node) bool {
		idx = unwrapExpr(idx)
		if idx == nil {
			return false
		}
		switch kind(idx) {
		case "number":
			return f.text(idx) == "1"
		case "string":
			lit := f.literal(idx)
			return lit != nil && *lit == "1"
		}
		return false
	}
	switch kind(n) {
	case "subscript_expression":
		if !isTokenIndex(n.ChildByFieldName("index")) {
			return nil, false
		}
		recv, ok := f.tsSplitCallReceiver(n.ChildByFieldName("object"))
		if !ok {
			return nil, false
		}
		return recv, true
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "at" {
			return nil, false
		}
		args := n.ChildByFieldName("arguments")
		if args == nil || childCount(args) != 1 {
			return nil, false
		}
		if !isTokenIndex(first(args)) {
			return nil, false
		}
		return f.tsSplitCallReceiver(fn.ChildByFieldName("object"))
	}
	return nil, false
}

func (f *sourceFile) tsSplitCallReceiver(n *sitter.Node) (*sitter.Node, bool) {
	n = unwrapExpr(n)
	fn, ok := f.tsStringNormalizationCall(n)
	if ok {
		n = fn
	}
	if kind(n) != "call_expression" {
		return nil, false
	}
	callee := unwrapExpr(n.ChildByFieldName("function"))
	if kind(callee) != "member_expression" || f.text(callee.ChildByFieldName("property")) != "split" {
		return nil, false
	}
	args := n.ChildByFieldName("arguments")
	if args == nil || childCount(args) != 1 || kind(unwrapExpr(first(args))) == "spread_element" {
		return nil, false
	}
	sep := unwrapExpr(first(args))
	if f.literal(sep) == nil {
		if kind(sep) != "regex" {
			return nil, false
		}
		raw := f.text(sep)
		if !strings.Contains(raw, `\s`) && !strings.Contains(raw, " ") {
			return nil, false
		}
	}
	return unwrapExpr(callee.ChildByFieldName("object")), true
}

func (f *sourceFile) processEnvKey(n *sitter.Node) string {
	n = unwrapExpr(n)
	switch kind(n) {
	case "member_expression":
		if prop := f.text(n.ChildByFieldName("property")); prop != "" {
			return prop
		}
	case "subscript_expression":
		if lit := f.literal(n.ChildByFieldName("index")); lit != nil {
			return *lit
		}
	}
	return f.text(n)
}

func (f *sourceFile) tsIsAbsentValue(n *sitter.Node) bool {
	n = unwrapExpr(n)
	if n == nil {
		return false
	}
	switch kind(n) {
	case "null", "undefined":
		return true
	case "string", "template_string":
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
	if kind(n) == "await_expression" {
		if inner, _ := tsUnwrapAwait(n); inner != nil {
			n = inner
		}
	}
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
		hasLiteral, sawSecret, allSecret, allNonEmpty, anyNonEmpty := false, false, true, true, false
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
				if v.secretLiteral || v.nonEmpty {
					anyNonEmpty = true
				} else {
					allNonEmpty = false
				}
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
		return authVal{kind: authValSecret, secretKeys: keys, nonEmpty: allNonEmpty && (hasLiteral || anyNonEmpty)}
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
			case "at":
				if args != nil && childCount(args) == 1 {
					if idx := unwrapExpr(first(args)); idx != nil && kind(idx) == "number" && f.text(idx) == "1" {
						inner := f.classifyAuthValue(object, locals, reqParam, env, depth+1, seen)
						if inner.isHeader() {
							inner.kind = authValHeader
							return inner
						}
					}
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
			if base, ok := f.tsAuthTokenSplitBase(n); ok {
				inner := f.classifyAuthValue(base, locals, reqParam, env, depth+1, seen)
				if inner.isHeader() {
					inner.kind = authValHeader
					return inner
				}
			}
		}
		if f.isProcessEnvExpr(n) {
			return authVal{kind: authValSecret, secretKeys: map[string]bool{f.processEnvKey(n): true}}
		}
		return authVal{}
	case "binary_expression":
		op := f.text(n.ChildByFieldName("operator"))
		if op == "+" {
			left := f.classifyAuthValue(n.ChildByFieldName("left"), locals, reqParam, env, depth+1, seen)
			right := f.classifyAuthValue(n.ChildByFieldName("right"), locals, reqParam, env, depth+1, seen)
			if (left.kind == authValSecret || left.kind == authValSecretBytes) &&
				(right.kind == authValSecret || right.kind == authValSecretBytes) {
				keys := map[string]bool{}
				if len(left.secretKeys) > 0 {
					for k := range left.secretKeys {
						keys[k] = true
					}
				}
				if len(right.secretKeys) > 0 {
					for k := range right.secretKeys {
						keys[k] = true
					}
				}
				if len(keys) == 0 {
					keys = nil
				}
				return authVal{
					kind:          authValSecret,
					secretKeys:    keys,
					secretLiteral: left.secretLiteral && right.secretLiteral,
					nonEmpty:      left.nonEmpty || right.nonEmpty,
				}
			}
			return authVal{}
		}
		if op == "&&" {
			left := f.classifyAuthValue(n.ChildByFieldName("left"), locals, reqParam, env, depth+1, seen)
			right := f.classifyAuthValue(n.ChildByFieldName("right"), locals, reqParam, env, depth+1, seen)
			switch {
			case left.isHeader() && right.isHeader():
				if right.headerName == "" {
					right.headerName = left.headerName
				}
				right.kind = authValHeader
				return right
			case left.isSecret() && right.isSecret():
				return right
			}
			return authVal{}
		}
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

func (f *sourceFile) tsExprHasInvocation(n *sitter.Node, depth int) bool {
	if n == nil || depth > 32 {
		return true
	}
	switch kind(n) {
	case "call_expression", "new_expression", "assignment_expression", "augmented_assignment_expression", "update_expression":
		return true
	}
	for child := range children(n) {
		if f.tsExprHasInvocation(child, depth+1) {
			return true
		}
	}
	return false
}

func (f *sourceFile) isSafePreAuthInit(value *sitter.Node, locals map[string]authVal, reqParam string, env *scope) bool {
	if value == nil {
		return true
	}
	if f.classifyAuthValue(value, locals, reqParam, env, 0, nil).kind != authValUnknown {
		return true
	}
	return !f.tsExprHasInvocation(value, 0)
}

func (f *sourceFile) updateAuthLocal(locals map[string]authVal, decl *sitter.Node, reqParam string, env *scope) bool {
	if locals == nil || decl == nil {
		return false
	}
	name := decl.ChildByFieldName("name")
	if name == nil {
		name = decl.ChildByFieldName("left")
	}
	value := decl.ChildByFieldName("value")
	if value == nil {
		value = decl.ChildByFieldName("right")
	}
	if !f.isSafePreAuthInit(value, locals, reqParam, env) {
		return false
	}
	if kind(name) != "identifier" {
		return true
	}
	local := f.text(name)
	if value == nil {
		delete(locals, local)
		return true
	}
	v := f.classifyAuthValue(value, locals, reqParam, env, 0, nil)
	v = f.authLocalSecretKey(v, local)
	locals[local] = v
	return true
}

func (f *sourceFile) applyAuthDeclarations(stmt *sitter.Node, locals map[string]authVal, reqParam string, env *scope) bool {
	if stmt == nil {
		return false
	}
	switch stmt.Kind() {
	case "lexical_declaration", "variable_declaration":
		for decl := range children(stmt) {
			if decl.Kind() == "variable_declarator" {
				if !f.updateAuthLocal(locals, decl, reqParam, env) {
					return false
				}
			}
		}
		return true
	case "expression_statement":
		inner := first(stmt)
		if inner != nil && (inner.Kind() == "assignment_expression" || inner.Kind() == "augmented_assignment_expression") {
			left := inner.ChildByFieldName("left")
			if kind(left) == "identifier" {
				return f.updateAuthLocal(locals, inner, reqParam, env)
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

// include combines independent sequential rejection guards: each guard must
// not reject for the request to proceed, so credential proofs and secret
// coverage accumulate across them.
func (p authRejectProof) include(other authRejectProof) authRejectProof {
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
	for kind(n) == "await_expression" {
		n = unwrapExpr(first(n))
	}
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
					if secret.isSecretLen() {
						return f.tsIsNumericZero(lit)
					}
					return secret.kind == authValSecret && f.tsIsAbsentValue(lit)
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
	case "member_expression", "subscript_expression":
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

func (f *sourceFile) seedOuterMiddlewareSecrets(locals map[string]authVal, fn *sitter.Node, env *scope, factoryNonEmptyID uintptr) {
	if env == nil {
		return
	}
	for s := env; s != nil; s = s.parent {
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
				nonEmpty:   factoryNonEmptyID != 0 && b.graphOwner == factoryNonEmptyID,
			}
		}
	}
}

func (f *sourceFile) provenMiddlewareAuthFunction(fn *sitter.Node, env *scope, factoryNonEmptyID uintptr) bool {
	if fn == nil {
		return false
	}
	params := f.authParamNames(fn)
	if len(params) == 0 || params[0] == "" {
		return false
	}
	fetchHandler := len(params) == 1
	if !fetchHandler && (len(params) < 3 || params[1] == "" || params[2] == "") {
		return false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return false
	}
	locals := make(map[string]authVal)
	f.seedOuterMiddlewareSecrets(locals, fn, env, factoryNonEmptyID)
	urlVars := make(map[string]bool)
	inLeadingPathGuards := true
	hasPathGuard := false
	guardPrefix := ""
	guardExact := false
	var accumulated authRejectProof
	var tail *sitter.Node
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		if kind(stmt) == "lexical_declaration" || kind(stmt) == "variable_declaration" {
			if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
				return false
			}
			f.trackRequestURLDecls(stmt, params[0], urlVars)
			continue
		}
		if kind(stmt) == "if_statement" {
			if inLeadingPathGuards && len(params) >= 3 && params[2] != "" {
				if p, e, ok := f.tsPathGuardPrefixIf(stmt, params[0], params[2], urlVars); ok {
					if !hasPathGuard {
						guardPrefix, guardExact, hasPathGuard = p, e, true
					} else {
						nextPrefix, nextExact, valid := intersectTSPathGuards(guardPrefix, guardExact, p, e)
						if !valid {
							return false
						}
						guardPrefix, guardExact = nextPrefix, nextExact
					}
					continue
				}
			}
			inLeadingPathGuards = false
			if stmt.ChildByFieldName("alternative") != nil {
				return false
			}
			if !f.rejectsAuthentication(stmt.ChildByFieldName("consequence"), fn, env) {
				if fetchHandler || accumulated.accepts() {
					return false
				}
				return f.provenPositiveMiddlewareAuthBranch(fn, stmt, locals, params, env)
			}
			proof := f.authRejectConditionProof(stmt.ChildByFieldName("condition"), locals, params[0], env, false, 0)
			accumulated = accumulated.include(proof)
			continue
		}
		tail = stmt
		break
	}
	if !accumulated.accepts() {
		return false
	}
	if fetchHandler {
		return true
	}
	for stmt := tail; stmt != nil; stmt = stmt.NextNamedSibling() {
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

// provenPositiveMiddlewareAuthBranch recognizes middleware that continues on a
// proven auth success condition and rejects every other request after the branch.
func (f *sourceFile) provenPositiveMiddlewareAuthBranch(fn, guard *sitter.Node, locals map[string]authVal, params []string, env *scope) bool {
	cond := guard.ChildByFieldName("condition")
	proof, ok := f.authSuccessExprProof(cond, locals, params[0], env, 0)
	if (!ok || !proof.satisfied()) && !f.positiveAuthPredicateCondition(cond, fn, params[0], env) {
		return false
	}
	if !f.tsContinuationBranch(guard.ChildByFieldName("consequence"), fn, params[2], env) {
		return false
	}
	next := guard.NextNamedSibling()
	for next != nil && kind(next) == "comment" {
		next = next.NextNamedSibling()
	}
	if next == nil {
		return false
	}
	after := next.NextNamedSibling()
	for after != nil && kind(after) == "comment" {
		after = after.NextNamedSibling()
	}
	if f.rejectsAuthenticationSequence(next, after, fn, env) {
		return true
	}
	return after == nil && f.rejectsAuthenticationAtEnd(next, fn, env)
}

func (f *sourceFile) positiveAuthPredicateCondition(cond, fn *sitter.Node, reqParam string, env *scope) bool {
	cond = unwrapExpr(cond)
	awaited := false
	if kind(cond) == "await_expression" {
		cond = unwrapExpr(first(cond))
		awaited = true
	}
	if kind(cond) != "call_expression" {
		return false
	}
	callee := unwrapExpr(cond.ChildByFieldName("function"))
	ref := f.reference(callee, env)
	helper := f.bindingHandler(ref)
	if helper == nil {
		return false
	}
	args := cond.ChildByFieldName("arguments")
	firstArg := unwrapExpr(first(args))
	if firstArg == nil || childCount(args) != 1 || kind(firstArg) != "identifier" {
		return false
	}
	argBinding := f.reference(firstArg, env)
	if argBinding.paramOwner != fn.Id() || argBinding.public != "" || f.text(firstArg) != reqParam {
		return false
	}
	helperParams := f.authParamNames(helper)
	if len(helperParams) != 1 || helperParams[0] == "" {
		return false
	}
	return f.provenRequestAuthPredicate(helper, helperParams[0], env, awaited)
}

func (f *sourceFile) tsContinuationBranch(stmt, fn *sitter.Node, nextParam string, env *scope) bool {
	if stmt == nil {
		return false
	}
	switch kind(stmt) {
	case "statement_block":
		var sawContinuation, sawReturn bool
		for child := range children(stmt) {
			if kind(child) == "comment" {
				continue
			}
			switch kind(child) {
			case "expression_statement":
				if sawContinuation || sawReturn {
					return false
				}
				if !f.containsContinuationCall(child, fn, nextParam, env, 0) {
					return false
				}
				sawContinuation = true
			case "return_statement":
				if child := first(child); child != nil && !f.containsContinuationCall(child, fn, nextParam, env, 0) {
					return false
				}
				sawReturn = true
			default:
				return false
			}
		}
		return sawContinuation || sawReturn
	case "return_statement":
		expr := first(stmt)
		return expr != nil && f.containsContinuationCall(expr, fn, nextParam, env, 0)
	case "expression_statement":
		return f.containsContinuationCall(stmt, fn, nextParam, env, 0)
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
		return f.provenMiddlewareAuthFunction(inner, env, fn.Id())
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
	if prefix, exact, ok := f.tsMiddlewareGuardPrefix(returned, env); ok && prefix != "" && (prefix != "/" || exact) {
		return false
	}
	if f.authMiddlewareFns[returned.Id()] {
		return true
	}
	return f.provenMiddlewareAuthFunction(returned, env, fn.Id())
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
	for kind(n) == "await_expression" {
		n = unwrapExpr(first(n))
	}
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
			truthy := func(expr *sitter.Node) (authSuccessProof, bool) {
				if p, ok := f.secretTruthyProof(expr, locals, reqParam, env); ok {
					return p, true
				}
				if v := f.classifyAuthValue(expr, locals, reqParam, env, 0, nil); v.isHeader() {
					return authSuccessProof{}, true
				}
				return authSuccessProof{}, false
			}
			leftProof, leftOK := f.authSuccessExprProof(n.ChildByFieldName("left"), locals, reqParam, env, depth+1)
			if !leftOK {
				leftProof, leftOK = truthy(n.ChildByFieldName("left"))
			}
			rightProof, rightOK := f.authSuccessExprProof(n.ChildByFieldName("right"), locals, reqParam, env, depth+1)
			if !rightOK {
				rightProof, rightOK = truthy(n.ChildByFieldName("right"))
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
	if fn == nil {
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
			if ok {
				accumulated.merge(proof)
			}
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

func (f *sourceFile) provenRequestAuthPredicate(helper *sitter.Node, reqParam string, env *scope, awaited bool) bool {
	if helper == nil || (f.authFunctionIsAsync(helper) && !awaited) {
		return false
	}
	return f.isAuthPredicateFunction(helper, reqParam, env)
}

func (f *sourceFile) isAuthPredicateFunction(helper *sitter.Node, reqParam string, env *scope) bool {
	if helper == nil {
		return false
	}
	params := f.authParamNames(helper)
	if len(params) == 0 || params[0] == "" {
		return false
	}
	if reqParam == "" {
		reqParam = params[0]
	}
	if f.provenAuthSuccessFunction(helper, map[string]authVal{}, reqParam, env) {
		return true
	}
	if len(params) < 2 || params[1] == "" {
		return false
	}
	// Parameter-role predicate: (header, expected, ...) compares an inbound
	// header-derived value with a caller-supplied secret.
	locals := make(map[string]authVal, len(params))
	for i, name := range params {
		if name == "" {
			return false
		}
		if i == 0 {
			locals[name] = authVal{kind: authValHeader, headerName: name}
		} else {
			locals[name] = authVal{kind: authValSecret, secretLiteral: true, nonEmpty: true, secretKeys: map[string]bool{name: true}}
		}
	}
	return f.provenAuthSuccessFunction(helper, locals, "", env)
}

func (f *sourceFile) guardPredicateCall(cond *sitter.Node) (*sitter.Node, bool) {
	cond = unwrapExpr(cond)
	if cond == nil {
		return nil, false
	}
	if kind(cond) == "await_expression" {
		cond = unwrapExpr(first(cond))
	}
	if cond == nil {
		return nil, false
	}
	if kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!" {
		arg := unwrapExpr(cond.ChildByFieldName("argument"))
		awaited := false
		if kind(arg) == "await_expression" {
			arg = unwrapExpr(first(arg))
			awaited = true
		}
		if kind(arg) == "call_expression" {
			return arg, awaited
		}
		return nil, false
	}
	if kind(cond) == "binary_expression" {
		op := f.text(cond.ChildByFieldName("operator"))
		if op != "===" && op != "==" {
			return nil, false
		}
		left, right := unwrapExpr(cond.ChildByFieldName("left")), unwrapExpr(cond.ChildByFieldName("right"))
		var call *sitter.Node
		switch {
		case kind(right) == "false":
			call = left
		case kind(left) == "false":
			call = right
		default:
			return nil, false
		}
		awaited := false
		if kind(call) == "await_expression" {
			call = unwrapExpr(first(call))
			awaited = true
		}
		if kind(call) == "call_expression" {
			return call, awaited
		}
	}
	return nil, false
}

type authPredicateVar struct {
	ok      bool
	pending *facts.TransportSymbol
	awaited bool
}

func (f *sourceFile) provenInlineRouteAuthGuard(fn *sitter.Node, env *scope) (proven bool, pending *facts.TransportSymbol, awaited bool) {
	if fn == nil || env == nil {
		return false, nil, false
	}
	params := f.authParamNames(fn)
	if len(params) < 1 || params[0] == "" {
		return false, nil, false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return false, nil, false
	}
	predVars := make(map[string]authPredicateVar)
	locals := make(map[string]authVal)
	urlVars := make(map[string]bool)
	inLeadingPathGuards := true
	hasPathGuard := false
	guardPrefix := ""
	guardExact := false
	var guard *sitter.Node
	for stmt := range children(body) {
		if kind(stmt) == "comment" {
			continue
		}
		if kind(stmt) == "lexical_declaration" || kind(stmt) == "variable_declaration" {
			if name, call, awaitedCall, ok := f.tsSinglePredicateDecl(stmt); ok {
				if f.tsContainsHandlerOrContinuationCall(call, fn, params, env, 0) {
					return false, nil, false
				}
				pv, ok := f.provenPredicateCallArg(call, fn, params[0], env, awaitedCall)
				if !ok {
					return false, nil, false
				}
				predVars[name] = pv
				inLeadingPathGuards = false
				continue
			}
			if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
				return false, nil, false
			}
			f.trackRequestURLDecls(stmt, params[0], urlVars)
			continue
		}
		if kind(stmt) == "if_statement" {
			if inLeadingPathGuards && len(params) >= 3 && params[2] != "" {
				if p, e, ok := f.tsPathGuardPrefixIf(stmt, params[0], params[2], urlVars); ok {
					if !hasPathGuard {
						guardPrefix, guardExact, hasPathGuard = p, e, true
					} else {
						nextPrefix, nextExact, valid := intersectTSPathGuards(guardPrefix, guardExact, p, e)
						if !valid {
							return false, nil, false
						}
						guardPrefix, guardExact = nextPrefix, nextExact
					}
					continue
				}
			}
			guard = stmt
			break
		}
		if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
			return false, nil, false
		}
	}
	if guard == nil || guard.ChildByFieldName("alternative") != nil {
		return false, nil, false
	}
	var directCall *sitter.Node
	var directAwaited bool
	var predicateVar *authPredicateVar
	if call, awaitedCall := f.guardPredicateCall(guard.ChildByFieldName("condition")); call != nil {
		if len(predVars) != 0 {
			return false, nil, false
		}
		directCall, directAwaited = call, awaitedCall
	} else if name, ok := f.guardPredicateIdentifier(guard.ChildByFieldName("condition")); ok {
		pv, found := predVars[name]
		if !found || len(predVars) != 1 {
			return false, nil, false
		}
		predicateVar = &pv
	} else {
		return false, nil, false
	}
	if !f.rejectsAuthentication(guard.ChildByFieldName("consequence"), fn, env) {
		return false, nil, false
	}
	if len(params) >= 3 && params[2] != "" {
		continued := false
		for stmt := guard.NextNamedSibling(); stmt != nil; stmt = stmt.NextNamedSibling() {
			if kind(stmt) == "comment" {
				continue
			}
			if kind(stmt) == "throw_statement" {
				return false, nil, false
			}
			if f.containsContinuationCall(stmt, fn, params[2], env, 0) {
				continued = true
				break
			}
		}
		if !continued {
			return false, nil, false
		}
	}
	if predicateVar != nil {
		return true, predicateVar.pending, predicateVar.awaited
	}
	callee := unwrapExpr(directCall.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return false, nil, false
	}
	ref := f.reference(callee, env)
	helper := f.bindingHandler(ref)
	args := directCall.ChildByFieldName("arguments")
	firstArg := unwrapExpr(first(args))
	if firstArg == nil || childCount(args) != 1 || kind(firstArg) != "identifier" {
		return false, nil, false
	}
	argBinding := f.reference(firstArg, env)
	if argBinding.paramOwner != fn.Id() || argBinding.public != "" || f.text(firstArg) != params[0] {
		return false, nil, false
	}
	if helper != nil {
		helperParams := f.authParamNames(helper)
		if len(helperParams) != 1 || helperParams[0] == "" {
			return false, nil, false
		}
		if !f.provenRequestAuthPredicate(helper, helperParams[0], env, directAwaited) {
			return false, nil, false
		}
		return true, nil, false
	}
	if ref.ref.file != "" && ref.ref.name != "" && ref.ref.name != "*" {
		target := facts.TransportSymbol{File: ref.ref.file, Name: ref.ref.name}
		return true, &target, directAwaited
	}
	return false, nil, false
}

func (f *sourceFile) tsSinglePredicateDecl(stmt *sitter.Node) (name string, call *sitter.Node, awaited bool, ok bool) {
	if kind(stmt) != "lexical_declaration" && kind(stmt) != "variable_declaration" {
		return "", nil, false, false
	}
	var decl *sitter.Node
	for child := range children(stmt) {
		if kind(child) != "variable_declarator" {
			return "", nil, false, false
		}
		if decl != nil {
			return "", nil, false, false
		}
		decl = child
	}
	if decl == nil {
		return "", nil, false, false
	}
	nameNode := decl.ChildByFieldName("name")
	value := decl.ChildByFieldName("value")
	if kind(nameNode) != "identifier" || value == nil {
		return "", nil, false, false
	}
	value = unwrapExpr(value)
	if kind(value) == "await_expression" {
		value = unwrapExpr(first(value))
		awaited = true
	}
	if kind(value) == "call_expression" {
		call = value
	}
	return f.text(nameNode), call, awaited, call != nil
}

func (f *sourceFile) provenPredicateCallArg(call, fn *sitter.Node, reqParam string, env *scope, awaited bool) (authPredicateVar, bool) {
	var out authPredicateVar
	if call == nil || kind(call) != "call_expression" {
		return out, false
	}
	callee := unwrapExpr(call.ChildByFieldName("function"))
	if kind(callee) != "identifier" && kind(callee) != "member_expression" {
		return out, false
	}
	args := call.ChildByFieldName("arguments")
	firstArg := unwrapExpr(first(args))
	if firstArg == nil || childCount(args) != 1 || kind(firstArg) != "identifier" {
		return out, false
	}
	argBinding := f.reference(firstArg, env)
	if argBinding.paramOwner != fn.Id() || argBinding.public != "" || f.text(firstArg) != reqParam {
		return out, false
	}
	ref := f.reference(callee, env)
	if helper := f.bindingHandler(ref); helper != nil {
		helperParams := f.authParamNames(helper)
		if len(helperParams) != 1 || helperParams[0] == "" || !f.provenRequestAuthPredicate(helper, helperParams[0], env, awaited) {
			return out, false
		}
		out.ok = true
		return out, true
	}
	if ref.ref.file != "" && ref.ref.name != "" && ref.ref.name != "*" {
		target := facts.TransportSymbol{File: ref.ref.file, Name: ref.ref.name}
		out.pending = &target
		out.awaited = awaited
		return out, true
	}
	return out, false
}

func (f *sourceFile) guardPredicateIdentifier(cond *sitter.Node) (string, bool) {
	cond = unwrapExpr(cond)
	if cond == nil {
		return "", false
	}
	if kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!" {
		arg := unwrapExpr(cond.ChildByFieldName("argument"))
		if kind(arg) == "identifier" {
			return f.text(arg), true
		}
		return "", false
	}
	if kind(cond) == "binary_expression" {
		op := f.text(cond.ChildByFieldName("operator"))
		if op != "===" && op != "==" {
			return "", false
		}
		left, right := unwrapExpr(cond.ChildByFieldName("left")), unwrapExpr(cond.ChildByFieldName("right"))
		if kind(right) == "false" && kind(left) == "identifier" {
			return f.text(left), true
		}
		if kind(left) == "false" && kind(right) == "identifier" {
			return f.text(right), true
		}
	}
	return "", false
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
	if f.provenMiddlewareAuthFunction(fn, env, 0) {
		if prefix, exact, ok := f.tsMiddlewareGuardPrefix(fn, env); !ok || prefix == "" || (prefix == "/" && !exact) {
			f.authMiddlewareFns[fn.Id()] = true
		}
		f.knownAuthFns[fn.Id()] = true
		f.transports.Options(fn.Id()).Auth = true
		return
	}
	if f.provenAuthFactoryFunction(fn, env) {
		f.authFactoryFns[fn.Id()] = true
		f.knownAuthFns[fn.Id()] = true
		return
	}
	if proven, pending, awaited := f.provenInlineRouteAuthGuard(fn, env); proven {
		if pending != nil {
			f.transports.AuthPredicateImport(fn.Id(), *pending, awaited)
		} else {
			f.transports.Options(fn.Id()).Auth = true
		}
	}
	f.knownAuthFns[fn.Id()] = true
}

// provenLocalhostGuardFunction recognizes a helper that validates a host or
// origin URL against literal loopback hostnames.
func (f *sourceFile) provenLocalhostGuardFunction(fn *sitter.Node) bool {
	if fn == nil || !isFunction(fn) || fn.EndByte()-fn.StartByte() > 4096 || fn.EndByte() > uint(len(f.data)) {
		return false
	}
	segment := f.data[fn.StartByte():fn.EndByte()]
	mentionsLoopback := bytes.Contains(segment, []byte("localhost")) ||
		bytes.Contains(segment, []byte("127.0.0.1")) ||
		bytes.Contains(segment, []byte("::1"))
	if !mentionsLoopback {
		return false
	}
	hasLoopback, hasHostContext := false, false
	var scan func(n *sitter.Node, depth int)
	scan = func(n *sitter.Node, depth int) {
		if n == nil || depth > 64 || hasLoopback && hasHostContext {
			return
		}
		switch kind(n) {
		case "string":
			if lit := f.literal(n); lit != nil && isLoopbackHostLiteral(*lit) {
				if p := n.Parent(); p != nil && kind(p) == "binary_expression" {
					switch f.text(p.ChildByFieldName("operator")) {
					case "===", "!==", "==", "!=":
						hasLoopback = true
					}
				}
			}
		case "regex":
			raw := f.text(n)
			pattern := raw
			if pat := n.ChildByFieldName("pattern"); pat != nil {
				pattern = f.text(pat)
			}
			trimmed := strings.TrimSpace(pattern)
			lower := strings.ToLower(trimmed)
			wildcard := strings.Contains(trimmed, ".*") || strings.Contains(trimmed, ".+") || strings.Contains(trimmed, "[^")
			anchoredLoopback := strings.Contains(lower, "localhost") || strings.Contains(lower, "127\\.0\\.0\\.1") || strings.Contains(lower, "::1")
			if strings.HasPrefix(trimmed, "^") && strings.HasSuffix(trimmed, "$") && !wildcard && anchoredLoopback {
				hasLoopback = true
			}
		case "property_identifier", "identifier":
			switch strings.ToLower(f.text(n)) {
			case "hostname", "host", "origin":
				hasHostContext = true
			}
		}
		for child := range children(n) {
			scan(child, depth+1)
		}
	}
	scan(fn.ChildByFieldName("body"), 0)
	return hasLoopback && hasHostContext
}

func isLoopbackHostLiteral(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, prefix := range []string{"http://", "https://"} {
		if rest, ok := strings.CutPrefix(s, prefix); ok {
			s = rest
			break
		}
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			s = s[1:end]
		}
	} else if colon := strings.LastIndexByte(s, ':'); colon > 0 {
		s = s[:colon]
	}
	return facts.IsLoopbackHost(s)
}

type transportGuardedMiddleware struct {
	prefix string
	exact  bool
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
		if !f.tsIsRequestURLExpr(left, reqParam, urlVars) {
			return false
		}
		if f.tsIsRequestURLExpr(right, reqParam, urlVars) {
			return true
		}
		u := unwrapExpr(right)
		if kind(u) != "string" && kind(u) != "template_string" {
			return false
		}
		lit := f.literal(u)
		return lit != nil && *lit == ""
	}
	return false
}

func tsGuardPathCovers(prefix, target string) bool {
	if !strings.HasPrefix(prefix, "/") || !strings.HasPrefix(target, "/") {
		return false
	}
	// JS startsWith matches raw string prefixes, not path segments.
	return strings.HasPrefix(target, prefix)
}

func tsGuardPathCoversExact(prefix, target string, exact bool) bool {
	if exact {
		return prefix == target || strings.TrimSuffix(prefix, "/") == strings.TrimSuffix(target, "/")
	}
	return tsGuardPathCovers(prefix, target)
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

func (f *sourceFile) trackRequestURLDecls(stmt *sitter.Node, reqParam string, urlVars map[string]bool) {
	for decl := range children(stmt) {
		if kind(decl) != "variable_declarator" {
			continue
		}
		name := decl.ChildByFieldName("name")
		if kind(name) != "identifier" {
			continue
		}
		value := decl.ChildByFieldName("value")
		if value != nil && f.tsIsRequestURLExpr(value, reqParam, urlVars) {
			urlVars[f.text(name)] = true
		} else {
			delete(urlVars, f.text(name))
		}
	}
}

func (f *sourceFile) tsPathGuardPrefixIf(stmt *sitter.Node, reqParam, nextParam string, urlVars map[string]bool) (string, bool, bool) {
	if kind(stmt) != "if_statement" || stmt.ChildByFieldName("alternative") != nil {
		return "", false, false
	}
	if !f.tsReturnsContinuation(stmt.ChildByFieldName("consequence"), nextParam) {
		return "", false, false
	}
	cond := unwrapExpr(stmt.ChildByFieldName("condition"))
	var prefix string
	exact := false
	switch {
	case kind(cond) == "unary_expression" && f.text(cond.ChildByFieldName("operator")) == "!":
		call := unwrapExpr(cond.ChildByFieldName("argument"))
		if kind(call) != "call_expression" {
			return "", false, false
		}
		callee := unwrapExpr(call.ChildByFieldName("function"))
		if kind(callee) != "member_expression" || f.text(callee.ChildByFieldName("property")) != "startsWith" {
			return "", false, false
		}
		if !f.tsIsRequestURLExpr(callee.ChildByFieldName("object"), reqParam, urlVars) {
			return "", false, false
		}
		args := call.ChildByFieldName("arguments")
		firstArg := first(args)
		if firstArg == nil || childCount(args) != 1 || kind(firstArg) == "spread_element" {
			return "", false, false
		}
		lit := f.literal(firstArg)
		if lit == nil {
			return "", false, false
		}
		prefix = *lit
	case kind(cond) == "binary_expression":
		op := f.text(cond.ChildByFieldName("operator"))
		if op != "!==" && op != "!=" {
			return "", false, false
		}
		left, right := cond.ChildByFieldName("left"), cond.ChildByFieldName("right")
		if !f.tsIsRequestURLExpr(left, reqParam, urlVars) {
			left, right = right, left
		}
		if !f.tsIsRequestURLExpr(left, reqParam, urlVars) {
			return "", false, false
		}
		lit := f.literal(right)
		if lit == nil {
			return "", false, false
		}
		prefix = *lit
		exact = true
	default:
		return "", false, false
	}
	if prefix == "" || !strings.HasPrefix(prefix, "/") {
		return "", false, false
	}
	return prefix, exact, true
}

func intersectTSPathGuards(p1 string, e1 bool, p2 string, e2 bool) (string, bool, bool) {
	switch {
	case !e1 && !e2:
		if strings.HasPrefix(p1, p2) {
			return p1, false, true
		}
		if strings.HasPrefix(p2, p1) {
			return p2, false, true
		}
		return "", false, false
	case e1 && !e2:
		if tsGuardPathCovers(p2, p1) {
			return p1, true, true
		}
		return "", false, false
	case !e1 && e2:
		if tsGuardPathCovers(p1, p2) {
			return p2, true, true
		}
		return "", false, false
	default:
		if p1 == p2 {
			return p1, true, true
		}
		return "", false, false
	}
}

func (f *sourceFile) tsContainsHandlerOrContinuationCall(n, owner *sitter.Node, params []string, env *scope, depth int) bool {
	if n == nil || depth > 32 {
		return true
	}
	if kind(n) == "call_expression" {
		fn := unwrapExpr(n.ChildByFieldName("function"))
		switch kind(fn) {
		case "identifier":
			name := f.text(fn)
			if len(params) >= 3 && params[2] != "" && name == params[2] {
				return true
			}
			if env != nil {
				if b, ok := env.lookup(name); ok && b.graphOwner == owner.Id() && b.graphSlot.Position == 3 {
					return true
				}
			}
		case "member_expression":
			switch f.text(fn.ChildByFieldName("property")) {
			case "fetch", "handleRequest", "handlePostMessage":
				return true
			}
		}
	}
	for child := range children(n) {
		if f.tsContainsHandlerOrContinuationCall(child, owner, params, env, depth+1) {
			return true
		}
	}
	return false
}

// tsMiddlewareGuardPrefix proves an unconditional top-level early-return path
// guard for a middleware that bypasses non-matching paths via next().
func (f *sourceFile) tsMiddlewareGuardPrefix(fn *sitter.Node, env *scope) (string, bool, bool) {
	if fn == nil {
		return "", false, false
	}
	params := f.authParamNames(fn)
	if len(params) < 3 || params[0] == "" || params[2] == "" {
		return "", false, false
	}
	body := fn.ChildByFieldName("body")
	if kind(body) != "statement_block" {
		return "", false, false
	}
	locals := make(map[string]authVal)
	urlVars := make(map[string]bool)
	hasGuard := false
	prefix := ""
	exact := false
	for stmt := range children(body) {
		switch kind(stmt) {
		case "comment":
			continue
		case "lexical_declaration", "variable_declaration":
			if !f.applyAuthDeclarations(stmt, locals, params[0], env) {
				return prefix, exact, hasGuard
			}
			f.trackRequestURLDecls(stmt, params[0], urlVars)
		case "if_statement":
			p, e, ok := f.tsPathGuardPrefixIf(stmt, params[0], params[2], urlVars)
			if !ok {
				return prefix, exact, hasGuard
			}
			if !hasGuard {
				prefix, exact, hasGuard = p, e, true
				continue
			}
			nextPrefix, nextExact, valid := intersectTSPathGuards(prefix, exact, p, e)
			if !valid {
				return "", false, false
			}
			prefix, exact = nextPrefix, nextExact
		default:
			return prefix, exact, hasGuard
		}
	}
	return prefix, exact, hasGuard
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
