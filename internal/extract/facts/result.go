// Package facts defines the output shared by static language extractors.
package facts

import (
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type Result struct {
	Matches                 []opengrep.SinkMatch
	Transports              []model.TransportFact
	Tools                   []model.ToolFact
	Resources               []model.ResourceFact
	ParseErrors             []model.ParseError
	UnresolvedDescriptions  []model.UnresolvedDescription
	UnresolvedRegistrations []model.UnresolvedRegistration
	MCPIndicators           []model.UnresolvedRegistration
	CrossFileHelperCalls    []model.HelperCall
}

// Merge appends one complete language or file in dispatch order.
func (r *Result) Merge(part Result) {
	r.Transports = append(r.Transports, part.Transports...)
	r.Resources = append(r.Resources, part.Resources...)
	r.Tools = append(r.Tools, part.Tools...)
	r.Matches = append(r.Matches, part.Matches...)
	r.ParseErrors = append(r.ParseErrors, part.ParseErrors...)
	r.UnresolvedDescriptions = append(r.UnresolvedDescriptions, part.UnresolvedDescriptions...)
	r.UnresolvedRegistrations = append(r.UnresolvedRegistrations, part.UnresolvedRegistrations...)
	r.MCPIndicators = append(r.MCPIndicators, part.MCPIndicators...)
	r.CrossFileHelperCalls = append(r.CrossFileHelperCalls, part.CrossFileHelperCalls...)
}
