package python

import (
	"fmt"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/wif"
)

const (
	ruleWIFSpiffeInvalid = "AUTH-WIF-SPIFFE-INVALID"
	ruleWIFStaticSecret  = "TRANSPORT-WIF-STATIC-SECRET" //nolint:gosec // Static finding rule ID, not a credential.
)

func boundWIFValue(value string) string {
	const maxRunes = 240
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "..."
}

func (f *sourceFile) inspectWIFString(n *sitter.Node) {
	if f == nil || n == nil {
		return
	}
	value := f.literal(n)
	if value == nil {
		return
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(*value)), "spiffe:") {
		return
	}
	f.oauthScope = true
	if err := wif.ValidateSPIFFEURI(*value); err != nil {
		f.recordOAuthIssue(ruleWIFSpiffeInvalid, "spiffe_invalid", n,
			"Invalid SPIFFE workload identity URI: "+err.Error(), boundWIFValue(*value))
	}
}

func (f *sourceFile) wifContextKey(key string) bool {
	if !wif.IsContextKey(key) {
		return false
	}
	f.oauthScope = true
	return true
}

func (f *sourceFile) wifCallContext(fn *sitter.Node, env *scope) bool {
	if fn == nil || fn.EndByte()-fn.StartByte() > 256 {
		return false
	}
	name := strings.ToLower(env.resolve(f.text(fn)))
	if idx := strings.LastIndexByte(name, '.'); idx >= 0 {
		name = name[idx+1:]
	}
	for _, marker := range []string{"workload", "spiffe", "oidc", "federation", "wif"} {
		if strings.Contains(name, marker) {
			f.oauthScope = true
			return true
		}
	}
	return false
}

func (f *sourceFile) checkWIFEntry(key string, val, locNode *sitter.Node, inOAuthBlock bool, env *scope) {
	if key == "" {
		return
	}
	isContext := f.wifContextKey(key)
	canonical, secret := wif.SecretKey(key)
	if !secret || val == nil {
		return
	}
	if !inOAuthBlock && !isContext {
		return
	}
	f.oauthScope = true
	if wif.IsTestPath(f.path) {
		return
	}
	raw := f.wifSecretLiteral(val, env)
	if raw == nil || !wif.IsHardcodedSecret(*raw) {
		return
	}
	f.recordOAuthIssue(ruleWIFStaticSecret, canonical, locNode,
		fmt.Sprintf("Hardcoded %s literal in OAuth/WIF configuration block.", canonical),
		canonical+"=<hardcoded>")
}

func (f *sourceFile) wifSecretLiteral(n *sitter.Node, env *scope) *string {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "string":
		return f.literal(n)
	case "concatenated_string":
		return f.metadataLiteral(n, env)
	case "identifier":
		return f.metadataLiteral(n, env)
	default:
		return nil
	}
}

func (f *sourceFile) inspectWIFAssignment(n *sitter.Node, env *scope) {
	if f == nil || n == nil || n.Kind() != "assignment" {
		return
	}
	left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
	if left == nil || right == nil {
		return
	}
	key := ""
	switch left.Kind() {
	case "identifier":
		key = f.text(left)
	case "attribute":
		if attr := left.ChildByFieldName("attribute"); attr != nil {
			key = f.text(attr)
		}
	}
	if key == "" {
		return
	}
	f.checkWIFEntry(key, right, n, false, env)
}
