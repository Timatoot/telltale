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
