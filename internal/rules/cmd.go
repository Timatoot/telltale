package rules

import "github.com/Timatoot/telltale/internal/model"

const cmdInjection = "CMD-INJECTION"

var shellRule = rule{model.FamilyCommandInjection, model.High,
	"Input reaches a shell command", "An MCP parameter flows into a shell command.",
	"Use a fixed executable with an argument array and disable shell interpretation.", []string{"CWE-78"}}

const cmdEval = "CMD-CODE-EVAL"

var evalRule = rule{model.FamilyCommandInjection, model.High,
	"Input reaches code evaluation", "An MCP parameter flows into dynamically evaluated code.",
	"Replace dynamic evaluation with an explicit set of supported operations.", []string{"CWE-94"}}

const cmdArgInjection = "CMD-ARG-INJECTION"

var argRule = rule{model.FamilyCommandInjection, model.High,
	"Input reaches a command-line argument", "An MCP parameter can change command-line options or their values.",
	"Allowlist supported arguments and option values. Use an end-of-options separator where the executable supports one.", []string{"CWE-88"}}
