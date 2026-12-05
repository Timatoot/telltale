package rules

import "github.com/Timatoot/telltale/internal/model"

const sqlInjection = "SQL-INJECTION"

var queryRule = rule{model.FamilySQLInjection, model.High,
	"Input reaches SQL query text", "An MCP parameter flows into the text of a SQL statement.",
	"Bind input values using query parameters.", []string{"CWE-89"}}
