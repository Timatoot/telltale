package rules

import "github.com/Timatoot/telltale/internal/model"

const (
	envDynamicLookup = "ENV-DYNAMIC-LOOKUP"
	envExposure      = "ENV-VARIABLE-EXPOSURE"
)

var (
	envLookupRule = rule{model.FamilyEnvLeak, model.High,
		"Input controls an environment variable lookup",
		"An MCP parameter flows into a dynamic environment-variable lookup key.",
		"Resolve only fixed environment keys or select from an unmutated static allowlist or literal mapping.",
		[]string{"CWE-200"}}
	envExposureRule = rule{model.FamilyEnvLeak, model.High,
		"Process environment exposed to tool output or child process",
		"The process environment is copied, serialized, or forwarded into an MCP response, output sink, or child-process environment.",
		"Expose only explicit non-secret configuration fields and construct minimal allowlisted child-process environments.",
		[]string{"CWE-200"}}
)
