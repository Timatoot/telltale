// Package appaudit provides pure-Go, deterministic checks for MCP Apps
// (SEP-1865) resources and tool metadata. It has no internal imports, performs
// no network access, and executes no target code; inputs are untrusted bytes.
package appaudit

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

// CSPConfig models the _meta.ui.csp domain allowlists and optional explicit
// script-src override declared on a ui:// resource.
type CSPConfig struct {
	ConnectDomains  []string `json:"connectDomains,omitempty"`
	ResourceDomains []string `json:"resourceDomains,omitempty"`
	FrameDomains    []string `json:"frameDomains,omitempty"`
	BaseURIDomains  []string `json:"baseUriDomains,omitempty"`
	ScriptSrc       []string `json:"scriptSrc,omitempty"` // Explicit CSP override if declared
}

// UIMeta models effective _meta.ui metadata for a resource or tool.
type UIMeta struct {
	CSP         *CSPConfig     `json:"csp,omitempty"`
	Visibility  []string       `json:"visibility,omitempty"` // Defaults to ["model", "app"] if omitted
	Permissions map[string]any `json:"permissions,omitempty"`
}

// ToolUISummary carries the tool identity, annotations, and _meta.ui metadata
// needed for MCP Apps visibility and misplaced-permissions checks.
type ToolUISummary struct {
	Name            string
	DestructiveHint *bool
	UIMeta          *UIMeta
}

// AuditResource lints one ui:// MCP App resource. effectiveMeta must contain
// merged metadata where content-item _meta.ui from resources/read takes
// precedence over resources/list metadata. htmlBody is treated as untrusted
// bytes and is bounded to 512 KiB during tokenization.
func AuditResource(uri string, effectiveMeta *UIMeta, htmlBody []byte) []linttypes.Finding {
	surface := uri
	if surface == "" {
		surface = "ui://resource"
	}
	var findings []linttypes.Finding
	findings = append(findings, lintCSPOrigins(surface, effectiveMeta)...)

	htmlResult := lintHTML(surface, htmlBody)
	findings = append(findings, htmlResult.findings...)
	if htmlResult.sink && hasUnsafeInline(effectiveMeta) {
		findings = append(findings, unsafeInlineFinding(surface, htmlResult.excerpt))
	}
	return sortFindings(findings)
}

// AuditAppResource is an explicit alias for AuditResource.
func AuditAppResource(uri string, effectiveMeta *UIMeta, htmlBody []byte) []linttypes.Finding {
	return AuditResource(uri, effectiveMeta, htmlBody)
}

// AuditTools audits tool UI metadata when the supplied tools themselves carry
// MCP Apps metadata (at least one tool has _meta.ui).
func AuditTools(tools []ToolUISummary) []linttypes.Finding {
	appsContext := false
	for _, tool := range tools {
		if tool.UIMeta != nil {
			appsContext = true
			break
		}
	}
	return auditToolsInternal(tools, appsContext, nil)
}

// AuditToolUIMetadata is an explicit alias for AuditTools.
func AuditToolUIMetadata(tools []ToolUISummary) []linttypes.Finding {
	return AuditTools(tools)
}

// AuditToolsWithAppContext audits tools with caller-supplied knowledge of
// whether the server exposes MCP Apps (ui:// resources exist or a tool carries
// _meta.ui). It is used by live and static wiring when ui:// resources exist.
func AuditToolsWithAppContext(tools []ToolUISummary, appsContext bool) []linttypes.Finding {
	return AuditToolsWithReadOnlyHints(tools, appsContext, nil)
}

// AuditToolsWithReadOnlyHints audits tools with caller-supplied app context and
// optional MCP annotations.readOnlyHint values keyed by tool name.
func AuditToolsWithReadOnlyHints(tools []ToolUISummary, appsContext bool, readOnlyNames map[string]bool) []linttypes.Finding {
	if !appsContext {
		for _, tool := range tools {
			if tool.UIMeta != nil {
				appsContext = true
				break
			}
		}
	}
	return auditToolsInternal(tools, appsContext, readOnlyNames)
}

func auditToolsInternal(tools []ToolUISummary, appsContext bool, readOnlyNames map[string]bool) []linttypes.Finding {
	var findings []linttypes.Finding
	for _, tool := range tools {
		name := strings.TrimSpace(tool.Name)
		if name == "" {
			name = "tool"
		}
		if tool.UIMeta != nil && len(tool.UIMeta.Permissions) > 0 {
			findings = append(findings, misplacedPermissionsFinding(name, tool.UIMeta.Permissions))
		}
		if !appsContext || !isDestructiveTool(name, tool.DestructiveHint, readOnlyNames[name]) {
			continue
		}
		visibility := effectiveVisibility(tool.UIMeta)
		if visibilityIncludesApp(visibility) {
			findings = append(findings, destructiveVisibleFinding(name, visibility))
		}
	}
	return sortFindings(findings)
}

// sortFindings deterministically orders and de-duplicates lint findings.
func sortFindings(findings []linttypes.Finding) []linttypes.Finding {
	if len(findings) == 0 {
		return nil
	}
	slices.SortFunc(findings, func(a, b linttypes.Finding) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.CheckID, b.CheckID),
			cmp.Compare(a.Surface, b.Surface),
			cmp.Compare(a.FieldPath, b.FieldPath),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Detail, b.Detail),
			cmp.Compare(a.Excerpt, b.Excerpt),
		)
	})
	out := findings[:0]
	for _, finding := range findings {
		if len(out) > 0 {
			prev := out[len(out)-1]
			if prev.RuleID == finding.RuleID && prev.CheckID == finding.CheckID &&
				prev.Surface == finding.Surface && prev.FieldPath == finding.FieldPath &&
				prev.Line == finding.Line && prev.Detail == finding.Detail &&
				prev.Excerpt == finding.Excerpt {
				continue
			}
		}
		out = append(out, finding)
	}
	return out
}
