package rules

import "github.com/Timatoot/telltale/internal/model"

// Public pkg/appaudit findings are catalogued separately from the frozen
// Schema 1.2 static rule catalog so existing catalog-size contracts remain
// stable.
const (
	appUnsafeInlineCSP        = "APP-UNSAFE-INLINE-CSP"
	appDestructiveToolVisible = "APP-DESTRUCTIVE-TOOL-VISIBLE"
	appCSPOriginInvalid       = "APP-CSP-ORIGIN-INVALID"
	appMisplacedPermissions   = "APP-MISPLACED-PERMISSIONS"
	appDOMXSSOrPostMessage    = "APP-DOM-XSS-OR-POSTMESSAGE"
)

var appCatalog = map[string]rule{
	appUnsafeInlineCSP:        {model.FamilyAppSecurity, model.High, "Default unsafe-inline CSP with DOM XSS sink", "The MCP App resource relies on default 'unsafe-inline' CSP while containing a DOM XSS sink or unsafe unvalidated message handler; injected script can directly invoke tools and poison ui/update-model-context.", "Declare a strict CSP with a nonce- or hash-based script-src (never 'unsafe-inline'), remove DOM XSS sinks, validate event.origin or event.source in message handlers, and pass explicit postMessage target origins.", []string{"CWE-79", "CWE-693"}},
	appDestructiveToolVisible: {model.FamilyAppSecurity, model.High, "Destructive tool visible to MCP App UI", "A destructive or mutating tool remains visible to the MCP App iframe through default or explicit visibility including \"app\" instead of being restricted to [\"model\"].", "Set annotations.destructiveHint appropriately and restrict destructive or mutating tools with _meta.ui.visibility: [\"model\"] so the app iframe cannot invoke them.", []string{"CWE-284", "CWE-732"}},
	appCSPOriginInvalid:       {model.FamilyAppSecurity, model.Medium, "Invalid MCP App CSP origin configuration", "An MCP App _meta.ui.csp origin list contains a non-HTTPS, wildcard, malformed, path/query/fragment-bearing, or userinfo origin, or declares frameDomains that can escape the iframe CSP boundary.", "Use exact HTTPS origins without wildcards, paths, queries, fragments, or userinfo in _meta.ui.csp domain lists; avoid frameDomains unless strictly required and constrained.", []string{"CWE-693", "CWE-346"}},
	appMisplacedPermissions:   {model.FamilyAppSecurity, model.Medium, "Misplaced MCP App permissions metadata on tool", "The tool definition declares _meta.ui.permissions, but UI permissions belong on ui:// resource metadata rather than on a tool definition.", "Move _meta.ui.permissions to the corresponding ui:// resource metadata and keep tool metadata limited to visibility and resource linkage.", []string{"CWE-732"}},
	appDOMXSSOrPostMessage:    {model.FamilyAppSecurity, model.High, "DOM XSS sink, unvalidated message handler, or wildcard postMessage in MCP App HTML", "An MCP App HTML resource contains an inline event handler, javascript: URL, dangerous DOM XSS sink in inline script, an unvalidated inbound message handler, or a wildcard postMessage target origin to a non-parent target that can execute injected script in the app iframe.", "Remove inline event handlers and javascript: URLs, avoid innerHTML/outerHTML/document.write/eval/string timer sinks, validate event.origin or event.source in message handlers, and pass an explicit target origin to non-parent postMessage calls instead of \"*\".", []string{"CWE-79", "CWE-345"}},
}

func lookupRule(id string) (rule, bool) {
	if r, ok := catalog[id]; ok {
		return r, true
	}
	if r, ok := skillCatalog[id]; ok {
		return r, true
	}
	if r, ok := appCatalog[id]; ok {
		return r, true
	}
	if r, ok := poisonSurfaceCatalog[id]; ok {
		return r, true
	}
	if r, ok := chainCatalog[id]; ok {
		return r, true
	}
	r, ok := wifCatalog[id]
	return r, ok
}
