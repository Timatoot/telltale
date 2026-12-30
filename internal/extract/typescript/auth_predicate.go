package typescript

import (
	sitter "github.com/tree-sitter/go-tree-sitter"
)

// Prove a synchronous same-file helper returns true only for a fail-closed
// header/secret equality. Opaque, async, multi-branch, and fail-open
// predicates cannot establish an unconditional authentication guard.
func (f *sourceFile) provenAuthPredicate(call, header *sitter.Node, env *scope) bool {
	if call == nil || header == nil {
		return false
	}
	helper := f.bindingHandler(f.reference(call.ChildByFieldName("function"), env))
	if helper == nil || (f.authFunctionIsAsync(helper) && !tsCallAwaited(call)) {
		return false
	}
	params := f.authParamNames(helper)
	args := call.ChildByFieldName("arguments")
	if len(params) == 0 || childCount(args) != len(params) {
		return false
	}
	headerID := unwrapExpr(header).Id()
	locals := make(map[string]authVal, len(params))
	matchedHeader := false
	for i, name := range params {
		arg := nth(args, i)
		if name == "" || arg == nil || kind(arg) == "spread_element" {
			return false
		}
		if unwrapExpr(arg).Id() == headerID {
			locals[name] = authVal{kind: authValHeader, headerName: name}
			matchedHeader = true
			continue
		}
		v := f.classifyAuthValue(arg, nil, "", env, 0, nil)
		if v.kind == authValHeader || v.kind == authValHeaderBytes {
			return false
		}
		if v.isSecret() && !v.secretLiteral && !v.nonEmpty && f.hasEmptySecretGuardFor(call, arg, v.secretKeys, env) {
			v.nonEmpty = true
		}
		locals[name] = v
	}
	if !matchedHeader {
		return false
	}
	return f.provenAuthSuccessFunction(helper, locals, "", env)
}
