// Package facts defines the output shared by static language extractors.
package facts

import (
	"maps"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	MCPNoTools              = "mcp_sdk_no_tools_extracted"
	MCPUnsupportedFramework = "unsupported_mcp_framework"
	MCPManualDispatch       = "manual_jsonrpc_mcp_dispatch"
)

// MCPIndicator carries extraction evidence for zero-surface coverage promotion.
type MCPIndicator struct {
	Registration model.UnresolvedRegistration
	Key          string // normalized external package name for unsupported frameworks
}

// SinkKey uniquely identifies an Opengrep match for CST callee enrichment lookup.
type SinkKey struct {
	RuleID string
	Span   model.Location
}

type Result struct {
	Matches                 []opengrep.SinkMatch
	Transports              []model.TransportFact
	TransportSummaries      []TransportModuleSummary
	OAuthConfigIssues       []model.OAuthIssue
	OAuthScopeDetected      bool
	Tools                   []model.ToolFact
	Resources               []model.ResourceFact
	ParseErrors             []model.ParseError
	UnresolvedDescriptions  []model.UnresolvedDescription
	UnresolvedRegistrations []model.UnresolvedRegistration
	MCPIndicators           []MCPIndicator
	CrossFileHelperCalls    []model.HelperCall
	EnrichedCallees         map[SinkKey]string
}

// Merge appends one complete language or file in dispatch order.
func (r *Result) Merge(part Result) {
	r.Transports = append(r.Transports, part.Transports...)
	r.TransportSummaries = append(r.TransportSummaries, part.TransportSummaries...)
	r.OAuthConfigIssues = append(r.OAuthConfigIssues, part.OAuthConfigIssues...)
	r.OAuthScopeDetected = r.OAuthScopeDetected || part.OAuthScopeDetected
	r.Resources = append(r.Resources, part.Resources...)
	r.Tools = append(r.Tools, part.Tools...)
	r.Matches = append(r.Matches, part.Matches...)
	r.ParseErrors = append(r.ParseErrors, part.ParseErrors...)
	r.UnresolvedDescriptions = append(r.UnresolvedDescriptions, part.UnresolvedDescriptions...)
	r.UnresolvedRegistrations = append(r.UnresolvedRegistrations, part.UnresolvedRegistrations...)
	r.MCPIndicators = append(r.MCPIndicators, part.MCPIndicators...)
	r.CrossFileHelperCalls = append(r.CrossFileHelperCalls, part.CrossFileHelperCalls...)
	if len(part.EnrichedCallees) > 0 {
		if r.EnrichedCallees == nil {
			r.EnrichedCallees = make(map[SinkKey]string, len(part.EnrichedCallees))
		}
		maps.Copy(r.EnrichedCallees, part.EnrichedCallees)
	}
}
