package typescript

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

func boundTSWIFValue(value string) string {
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
	f.result.OAuthScopeDetected = true
	if err := wif.ValidateSPIFFEURI(*value); err != nil {
		f.recordOAuthIssue(ruleWIFSpiffeInvalid, "spiffe_invalid", n,
			"Invalid SPIFFE workload identity URI: "+err.Error(), boundTSWIFValue(*value))
	}
}

func (f *sourceFile) wifContextKey(key string) bool {
	if !wif.IsContextKey(key) {
		return false
	}
	f.result.OAuthScopeDetected = true
	return true
}

func (f *sourceFile) inspectWIFCallee(node *sitter.Node) {
	if f == nil || node == nil {
		return
	}
	node = unwrapExpr(node)
	if node == nil || node.EndByte()-node.StartByte() > 256 {
		return
	}
	name := strings.ToLower(f.text(node))
	if idx := strings.LastIndexByte(name, '.'); idx >= 0 {
		name = name[idx+1:]
	}
	for _, marker := range []string{"workload", "spiffe", "oidc", "federation", "wif"} {
		if strings.Contains(name, marker) {
			f.result.OAuthScopeDetected = true
			return
		}
	}
}

func (f *sourceFile) checkWIFObjectEntry(key string, val, locNode *sitter.Node, inOAuthBlock bool) {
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
	f.result.OAuthScopeDetected = true
	if wif.IsTestPath(f.path) {
		return
	}
	raw := f.wifSecretLiteral(val)
	if raw == nil || !wif.IsHardcodedSecret(*raw) {
		return
	}
	f.recordOAuthIssue(ruleWIFStaticSecret, canonical, locNode,
		fmt.Sprintf("Hardcoded %s literal in OAuth/WIF configuration block.", canonical),
		canonical+"=<hardcoded>")
}

func (f *sourceFile) wifSecretLiteral(n *sitter.Node) *string {
	if n == nil {
		return nil
	}
	resolved := unwrapExpr(f.constantValue(n))
	if resolved == nil {
		return nil
	}
	switch kind(resolved) {
	case "string", "template_string":
		return f.literal(resolved)
	default:
		return nil
	}
}

func (f *sourceFile) inspectWIFBinding(name, value *sitter.Node, _ *scope) {
	if f == nil || name == nil || value == nil {
		return
	}
	key := ""
	resolvedName := unwrapExpr(name)
	switch kind(resolvedName) {
	case "identifier":
		key = f.text(resolvedName)
	case "member_expression":
		if property := resolvedName.ChildByFieldName("property"); property != nil {
			key = f.text(property)
		}
	}
	if key == "" {
		return
	}
	f.checkWIFObjectEntry(key, value, value, wif.IsContextKey(key))
}
