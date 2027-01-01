package appaudit

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	// RuleCSPOriginInvalid flags malformed, wildcard, plaintext, or
	// path/query/userinfo-carrying CSP origins and frameDomains declarations.
	RuleCSPOriginInvalid = "APP-CSP-ORIGIN-INVALID"
	// RuleUnsafeInlineCSP flags MCP App resources that rely on default
	// 'unsafe-inline' script execution while containing DOM XSS sinks.
	RuleUnsafeInlineCSP = "APP-UNSAFE-INLINE-CSP"
	// RuleDOMXSSOrPostMessage flags inline event handlers, javascript: URLs,
	// DOM XSS sinks in inline script, unvalidated inbound message handlers, and
	// wildcard postMessage target origins to non-parent receivers.
	RuleDOMXSSOrPostMessage = "APP-DOM-XSS-OR-POSTMESSAGE"
	// RuleDestructiveToolVisible flags destructive tools left visible to the
	// MCP App UI iframe through default or explicit visibility.
	RuleDestructiveToolVisible = "APP-DESTRUCTIVE-TOOL-VISIBLE"
	// RuleMisplacedPermissions flags _meta.ui.permissions on a tool definition.
	RuleMisplacedPermissions = "APP-MISPLACED-PERMISSIONS"

	checkAppUI = "EXT-05"
)

// cspDomainField describes one CSP domain list in deterministic lint order.
type cspDomainField struct {
	name string
	list []string
}

func cspDomainFields(csp *CSPConfig) []cspDomainField {
	if csp == nil {
		return nil
	}
	return []cspDomainField{
		{name: "connectDomains", list: csp.ConnectDomains},
		{name: "resourceDomains", list: csp.ResourceDomains},
		{name: "frameDomains", list: csp.FrameDomains},
		{name: "baseUriDomains", list: csp.BaseURIDomains},
	}
}

// lintCSPOrigins validates each CSP origin list and flags any frameDomains
// declaration because iframe CSP boundaries can be escaped.
func lintCSPOrigins(surface string, meta *UIMeta) []linttypes.Finding {
	if meta == nil || meta.CSP == nil {
		return nil
	}
	var findings []linttypes.Finding
	for _, field := range cspDomainFields(meta.CSP) {
		for index, origin := range field.list {
			reason := cspOriginIssue(origin)
			if reason == "" {
				continue
			}
			findings = append(findings, cspOriginFinding(
				surface,
				fmt.Sprintf("_meta.ui.csp.%s[%d]", field.name, index),
				fmt.Sprintf("invalid CSP origin in %s: %s", field.name, reason),
				origin,
			))
		}
	}
	if len(meta.CSP.FrameDomains) > 0 {
		findings = append(findings, cspOriginFinding(
			surface,
			"_meta.ui.csp.frameDomains",
			"frameDomains declared — iframe CSP boundary escape risk",
			strings.Join(meta.CSP.FrameDomains, ", "),
		))
	}
	return findings
}

func cspOriginFinding(surface, fieldPath, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleCSPOriginInvalid,
		CheckID:        checkAppUI,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "Invalid MCP App CSP origin configuration",
		Summary:        "An MCP App _meta.ui.csp origin list contains a non-HTTPS, wildcard, malformed, path/query/fragment-bearing, or userinfo origin, or declares frameDomains that can escape the iframe CSP boundary.",
		Remediation:    "Use exact HTTPS origins without wildcards, paths, queries, fragments, or userinfo in _meta.ui.csp domain lists; avoid frameDomains unless strictly required and constrained.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail,
		Excerpt:        excerptText(excerpt, maxExcerptBytes),
		CWE:            []string{"CWE-693", "CWE-346"},
		OWASP:          []string{"MCP07"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: "MUST",
	}
}

// cspOriginIssue returns a deterministic reason when raw is not a valid CSP
// HTTPS origin, or the empty string when it is acceptable.
func cspOriginIssue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "origin is empty"
	}
	if trimmed == "*" {
		return "wildcard origin is not allowed"
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "origin is malformed"
		}
	}
	if strings.ContainsAny(trimmed, ";,") {
		return "origin contains invalid CSP delimiter"
	}
	if strings.Contains(trimmed, "\\") {
		return "origin must not include a path"
	}
	scheme, rest, ok := strings.Cut(trimmed, ":")
	if !ok || !strings.EqualFold(scheme, "https") {
		return "origin must use the https scheme"
	}
	if !strings.HasPrefix(rest, "//") {
		if rest == "" || strings.HasPrefix(rest, "/") {
			return "origin must include a host"
		}
		return "origin is malformed"
	}

	remainder := rest[2:]
	hasFragment := false
	if before, _, found := strings.Cut(remainder, "#"); found {
		hasFragment = true
		remainder = before
	}
	hasQuery := false
	if before, _, found := strings.Cut(remainder, "?"); found {
		hasQuery = true
		remainder = before
	}
	hasPath := false
	if before, _, found := strings.Cut(remainder, "/"); found {
		hasPath = true
		remainder = before
	}
	authority := remainder

	hostport := authority
	hasUserinfo := false
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		hasUserinfo = true
		hostport = authority[at+1:]
	}

	var host, port string
	if strings.HasPrefix(hostport, "[") {
		end := strings.Index(hostport, "]")
		if end < 0 {
			return "origin is malformed"
		}
		host = hostport[1:end]
		suffix := hostport[end+1:]
		if suffix != "" {
			if !strings.HasPrefix(suffix, ":") || strings.Contains(suffix[1:], ":") {
				return "origin is malformed"
			}
			port = suffix[1:]
		}
	} else {
		if strings.ContainsAny(hostport, "[]") || strings.Count(hostport, ":") > 1 {
			return "origin is malformed"
		}
		var found bool
		host, port, found = strings.Cut(hostport, ":")
		if !found {
			host, port = hostport, ""
		}
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return "origin is malformed"
		}
	}
	if host == "" {
		return "origin must include a host"
	}
	if host == "*" {
		return "wildcard host is not allowed"
	}
	if hasUserinfo {
		return "origin must not include userinfo"
	}
	if hasQuery {
		return "origin must not include a query"
	}
	if hasFragment {
		return "origin must not include a fragment"
	}
	if hasPath {
		return "origin must not include a path"
	}
	return ""
}

// hasUnsafeInline reports whether the effective CSP for a resource permits
// 'unsafe-inline' scripts. Under SEP-1865 an omitted CSP or a CSP without a
// strict nonce/hash script-src defaults to enabling 'unsafe-inline'.
func hasUnsafeInline(meta *UIMeta) bool {
	if meta == nil || meta.CSP == nil {
		return true
	}
	if len(meta.CSP.ScriptSrc) == 0 {
		return true
	}
	strict := false
	for _, raw := range meta.CSP.ScriptSrc {
		token := strings.ToLower(strings.TrimSpace(raw))
		unquoted := strings.Trim(token, `"'`)
		switch {
		case unquoted == "unsafe-inline", unquoted == "*":
			return true
		case strings.HasPrefix(unquoted, "nonce-") ||
			strings.HasPrefix(unquoted, "sha256-") ||
			strings.HasPrefix(unquoted, "sha384-") ||
			strings.HasPrefix(unquoted, "sha512-"):
			if unquoted != "nonce-" && unquoted != "sha256-" && unquoted != "sha384-" && unquoted != "sha512-" {
				strict = true
			}
		}
	}
	return !strict
}

// unsafeInlineFinding builds the paired APP-UNSAFE-INLINE-CSP finding emitted
// when a DOM XSS sink is present under an unsafe default CSP.
func unsafeInlineFinding(surface, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleUnsafeInlineCSP,
		CheckID:        checkAppUI,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Default unsafe-inline CSP with DOM XSS sink",
		Summary:        "The MCP App resource relies on default 'unsafe-inline' CSP while containing a DOM XSS sink or unsafe unvalidated message handler; injected script can directly invoke tools and poison ui/update-model-context.",
		Remediation:    "Declare a strict CSP with a nonce- or hash-based script-src (never 'unsafe-inline'), remove DOM XSS sinks, validate event.origin or event.source in message handlers, and pass explicit postMessage target origins.",
		Surface:        surface,
		FieldPath:      "_meta.ui.csp",
		Detail:         "default 'unsafe-inline' CSP is active with a DOM XSS sink; XSS directly enables tool invocation and ui/update-model-context poisoning",
		Excerpt:        excerptText(excerpt, maxExcerptBytes),
		CWE:            []string{"CWE-79", "CWE-693"},
		OWASP:          []string{"MCP05", "MCP06"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: "MUST",
	}
}

var destructiveNameTokens = []string{
	"delete", "remove", "drop", "destroy", "purge", "wipe", "truncate",
	"exec", "execute", "shell", "run_command", "write_file", "overwrite", "reset",
}

var compactNameReplacer = strings.NewReplacer("_", "", "-", "", " ", "", ".", "", "/", "")

// isDestructiveTool classifies a tool as destructive from its explicit hint or
// destructive verb token in its name (unless explicitly read-only).
func isDestructiveTool(name string, destructiveHint *bool, readOnly bool) bool {
	if destructiveHint != nil && *destructiveHint {
		return true
	}
	if readOnly {
		return false
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	compact := compactNameReplacer.Replace(name)
	for _, token := range destructiveNameTokens {
		if strings.Contains(name, token) || strings.Contains(compact, compactNameReplacer.Replace(token)) {
			return true
		}
	}
	return false
}

func effectiveVisibility(meta *UIMeta) []string {
	if meta != nil && len(meta.Visibility) > 0 {
		out := make([]string, len(meta.Visibility))
		copy(out, meta.Visibility)
		return out
	}
	return []string{"model", "app"}
}

func visibilityIncludesApp(visibility []string) bool {
	for _, entry := range visibility {
		if strings.EqualFold(strings.TrimSpace(entry), "app") {
			return true
		}
	}
	return false
}

func destructiveVisibleFinding(tool string, visibility []string) linttypes.Finding {
	if tool == "" {
		tool = "tool"
	}
	return linttypes.Finding{
		RuleID:         RuleDestructiveToolVisible,
		CheckID:        checkAppUI,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Destructive tool visible to MCP App UI",
		Summary:        "A destructive or mutating tool remains visible to the MCP App iframe through default or explicit visibility including \"app\" instead of being restricted to [\"model\"].",
		Remediation:    "Set annotations.destructiveHint appropriately and restrict destructive or mutating tools with _meta.ui.visibility: [\"model\"] so the app iframe cannot invoke them.",
		Surface:        tool,
		FieldPath:      "_meta.ui.visibility",
		Detail:         "destructive tool effective visibility includes \"app\"",
		Excerpt:        excerptText(strings.Join(visibility, ","), maxExcerptBytes),
		CWE:            []string{"CWE-284", "CWE-732"},
		OWASP:          []string{"MCP02", "MCP07"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: "SHOULD",
	}
}

func misplacedPermissionsFinding(tool string, permissions map[string]any) linttypes.Finding {
	if tool == "" {
		tool = "tool"
	}
	keys := make([]string, 0, len(permissions))
	for key := range permissions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	// Bound and sanitize permission key names. Values are never copied.
	if len(keys) > 16 {
		keys = keys[:16]
	}
	excerpt := strings.Join(keys, ",")
	return linttypes.Finding{
		RuleID:         RuleMisplacedPermissions,
		CheckID:        checkAppUI,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "Misplaced MCP App permissions metadata on tool",
		Summary:        "The tool definition declares _meta.ui.permissions, but UI permissions belong on ui:// resource metadata rather than on a tool definition.",
		Remediation:    "Move _meta.ui.permissions to the corresponding ui:// resource metadata and keep tool metadata limited to visibility and resource linkage.",
		Surface:        tool,
		FieldPath:      "_meta.ui.permissions",
		Detail:         "permissions declared on tool definition instead of ui:// resource (" + strconv.Itoa(len(permissions)) + " entries)",
		Excerpt:        excerptText(excerpt, maxExcerptBytes),
		CWE:            []string{"CWE-732"},
		OWASP:          []string{"MCP02"},
		SpecRefs:       []string{"SEP-1865"},
		NormativeLevel: "MUST",
	}
}
