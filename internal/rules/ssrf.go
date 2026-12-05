package rules

import "github.com/Timatoot/telltale/internal/model"

const ssrf = "SSRF-UNRESTRICTED-URL"

var urlRule = rule{model.FamilySSRF, model.High,
	"Input controls an outbound request destination", "An MCP parameter controls the URL or host of an outbound request.",
	"Restrict outbound requests to approved destinations.", []string{"CWE-918"}}
