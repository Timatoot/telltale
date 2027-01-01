package audit

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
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
	case "cmd-exec":
		return 1
	case "cmd-powershell-exec":
		return 2
	case "cmd-arg-exec":
		return 3
	case "cmd-eval":
		return 4
	case "sql-query":
		return 5
	case "fs-write-taint":
		return 6
	case "fs-delete-taint":
		return 7
	case "fs-read":
		return 8
	case "ssrf-redirect-bypass":
		return 9
	case "ssrf-url":
		return 10
	case "env-dynamic-lookup":
		return 11
	case "env-exposure":
		return 12
	case "secret-return-leak":
		return 13
	default:
		return 13
	}
}

func collectUnattributedLeads(matches []opengrep.SinkMatch, enriched map[facts.SinkKey]string) []model.UnattributedLead {
	type ssrfKey struct {
		span             model.Location
		taintedParameter string
	}
	redirectBypassKeys := make(map[ssrfKey]struct{})
	for _, m := range matches {
		if m.RuleID == "ssrf-redirect-bypass" && m.TaintedParameter != "" && !isScriptsPath(m.Span.Path) {
			redirectBypassKeys[ssrfKey{m.Span, m.TaintedParameter}] = struct{}{}
		}
	}

	seen := make(map[leadKey]struct{})
	var leads []model.UnattributedLead
	for _, m := range matches {
		if !m.IsTaintRule() || m.RuleID == "fs-weak-guard" || m.IsOAuthRule() || m.IsSamplingRule() || isScriptsPath(m.Span.Path) {
			continue
		}
		if m.RuleID == "ssrf-url" {
			if _, exists := redirectBypassKeys[ssrfKey{m.Span, m.TaintedParameter}]; exists {
				continue
			}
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
	for i, lead := range leads {
		leads[i].TaintedParameter = displayLeadParameter(lead.Span.Path, lead.TaintedParameter)
	}
	model.SortUnattributedLeads(leads)
	return leads
}

var shorthandIdentifier = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$]*$`)

// Opengrep renders shorthand properties as key/value pairs. Only collapse
// unambiguous pairs for display, leaving the original match key intact.
func displayLeadParameter(path, raw string) string {
	if len(raw) < 5 || len(raw) > 4096 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return raw
	}
	lang, _ := ingest.LanguageForPath(path)
	if lang != model.LangJavaScript && lang != model.LangTypeScript {
		return raw
	}
	parts := strings.Split(strings.Trim(raw[1:len(raw)-1], " "), " ")
	if len(parts)%2 != 0 {
		return raw
	}
	for i := 0; i < len(parts); i += 2 {
		if parts[i] != parts[i+1] || !shorthandIdentifier.MatchString(parts[i]) {
			return raw
		}
		parts[i/2] = parts[i]
	}
	return "{" + strings.Join(parts[:len(parts)/2], ", ") + "}"
}
