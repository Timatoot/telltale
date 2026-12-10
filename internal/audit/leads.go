package audit

import (
	"cmp"
	"slices"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const maxUnattributedLeads = 256

type leadKey struct {
	ruleID           string
	span             model.Location
	taintedParameter string
}

func leadRulePriority(ruleID string) int {
	switch ruleID {
	case "cmd-exec", "cmd-arg-exec":
		return 1
	case "cmd-eval":
		return 2
	case "sql-query":
		return 3
	case "fs-write-taint":
		return 4
	case "fs-delete-taint":
		return 5
	case "fs-read":
		return 6
	case "ssrf-redirect-bypass":
		return 7
	case "ssrf-url":
		return 8
	default:
		return 9
	}
}

func collectUnattributedLeads(matches []opengrep.SinkMatch, enriched map[facts.SinkKey]string) []model.UnattributedLead {
	seen := make(map[leadKey]struct{})
	var leads []model.UnattributedLead
	for _, m := range matches {
		if !m.IsTaintRule() || m.RuleID == "fs-weak-guard" || m.IsOAuthRule() || isScriptsPath(m.Span.Path) {
			continue
		}
		key := leadKey{
			ruleID:           m.RuleID,
			span:             m.Span,
			taintedParameter: m.TaintedParameter,
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		callee := enriched[facts.SinkKey{RuleID: m.RuleID, Span: m.Span}]
		if callee == "" {
			callee = m.RuleID
		}
		leads = append(leads, model.UnattributedLead{
			RuleID:           m.RuleID,
			Category:         m.Category(),
			Span:             m.Span,
			NormalizedCallee: callee,
			TaintedParameter: m.TaintedParameter,
		})
	}
	if len(leads) == 0 {
		return nil
	}
	// Rank deterministically by rule priority before truncating so capping is order-independent.
	slices.SortFunc(leads, func(a, b model.UnattributedLead) int {
		return cmp.Or(
			cmp.Compare(leadRulePriority(a.RuleID), leadRulePriority(b.RuleID)),
			cmp.Compare(a.Span.Path, b.Span.Path),
			cmp.Compare(a.Span.StartLine, b.Span.StartLine),
			cmp.Compare(a.Span.StartColumn, b.Span.StartColumn),
			cmp.Compare(a.Span.EndLine, b.Span.EndLine),
			cmp.Compare(a.Span.EndColumn, b.Span.EndColumn),
			cmp.Compare(a.NormalizedCallee, b.NormalizedCallee),
			cmp.Compare(a.TaintedParameter, b.TaintedParameter),
			cmp.Compare(a.RuleID, b.RuleID),
		)
	})
	if len(leads) > maxUnattributedLeads {
		leads = leads[:maxUnattributedLeads]
	}
	model.SortUnattributedLeads(leads)
	return leads
}
