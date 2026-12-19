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
		"Process environment exposed to MCP response or output",
		"The process environment is copied, serialized, logged, or sent to an MCP response or outbound output sink.",
		"Expose only explicit non-secret configuration fields instead of returning, logging, serializing, or sending the process environment.",
		[]string{"CWE-200"}}
)
