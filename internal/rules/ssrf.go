package rules

import "github.com/Timatoot/telltale/internal/model"

const (
	ssrf               = "SSRF-UNRESTRICTED-URL"
	ssrfRedirectBypass = "SSRF-REDIRECT-BYPASS" //nolint:gosec // Static finding rule ID, not a credential.
)

var (
	urlRule = rule{model.FamilySSRF, model.High,
		"Input controls an outbound request destination", "An MCP parameter controls the URL or host of an outbound request.",
		"Restrict outbound requests to approved destinations.", []string{"CWE-918"}}
	redirectRule = rule{model.FamilySSRF, model.High,
		"IP-guarded outbound request allows HTTP redirects", "An MCP parameter passes a private-IP check before an outbound request that follows HTTP redirects, allowing redirect-based SSRF bypass.",
		"Disable automatic HTTP redirects on IP-guarded requests or re-validate each redirect target against the private-IP guard.", []string{"CWE-918"}}
)
