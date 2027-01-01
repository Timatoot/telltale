package rules

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type samplingFindingItem struct {
	lang      string
	ruleID    string
	trigger   string
	loc       model.Location
	source    model.EvidenceSource
	detail    string
	excerpt   string
	surfaceID string
	trace     []model.Location
	callChain []string
}

// EvaluateSamplingIssues emits static MCP sampling security findings from
// Tree-sitter extraction records and Opengrep sampling taint matches.
func EvaluateSamplingIssues(issues []model.SamplingIssue, matches []opengrep.SinkMatch, verify bool) []model.Finding {
	var items []samplingFindingItem
	for _, issue := range issues {
		if _, ok := lookupRule(issue.RuleID); !ok {
			continue
		}
		lang := issue.Lang
		if lang == "" {
			lang = oauthLangForPath(issue.Location.Path)
		}
		if lang == "" {
			continue
		}
		items = append(items, samplingFindingItem{
			lang:      lang,
			ruleID:    issue.RuleID,
			trigger:   issue.Trigger,
			loc:       issue.Location,
			source:    model.SourceTreeSitter,
			detail:    issue.Detail,
			excerpt:   issue.Excerpt,
			surfaceID: issue.SurfaceID,
		})
	}
	for _, m := range matches {
		if m.RuleID != "sampling-system-prompt" || m.TaintedParameter == "" {
			continue
		}
		lang := oauthLangForPath(m.Span.Path)
		if lang == "" {
			continue
		}
		items = append(items, samplingFindingItem{
			lang:      lang,
			ruleID:    samplingPromptTaint,
			trigger:   "sampling_system_prompt_taint",
			loc:       m.Span,
			source:    model.SourceOpengrep,
			detail:    "sampling_system_prompt_taint",
			excerpt:   m.TaintedParameter,
			trace:     m.TaintTrace,
			callChain: m.CallChain,
		})
	}
	return evaluateSamplingItems(items, verify)
}

// EvaluateSampling is an alias for EvaluateSamplingIssues.
func EvaluateSampling(issues []model.SamplingIssue, matches []opengrep.SinkMatch, verify bool) []model.Finding {
	return EvaluateSamplingIssues(issues, matches, verify)
}

func evaluateSamplingItems(items []samplingFindingItem, verify bool) []model.Finding {
	if len(items) == 0 {
		return nil
	}
	slices.SortFunc(items, func(a, b samplingFindingItem) int {
		return cmp.Or(
			cmp.Compare(a.loc.Path, b.loc.Path),
			cmp.Compare(a.loc.StartLine, b.loc.StartLine),
			cmp.Compare(a.loc.StartColumn, b.loc.StartColumn),
			cmp.Compare(a.loc.EndLine, b.loc.EndLine),
			cmp.Compare(a.loc.EndColumn, b.loc.EndColumn),
			cmp.Compare(a.ruleID, b.ruleID),
			cmp.Compare(a.trigger, b.trigger),
			cmp.Compare(a.source, b.source),
			cmp.Compare(a.detail, b.detail),
			cmp.Compare(a.excerpt, b.excerpt),
			cmp.Compare(a.surfaceID, b.surfaceID),
			slices.Compare(a.callChain, b.callChain),
		)
	})
	items = slices.CompactFunc(items, func(a, b samplingFindingItem) bool {
		return a.ruleID == b.ruleID &&
			a.trigger == b.trigger &&
			a.loc == b.loc &&
			a.source == b.source
	})

	type ordinalKey struct {
		path, ruleID, trigger string
	}
	ordinals := make(map[ordinalKey]int)
	surfaceOrdinals := make(map[string]int)
	var findings []model.Finding
	for _, item := range items {
		if _, ok := lookupRule(item.ruleID); !ok {
			continue
		}
		okey := ordinalKey{item.loc.Path, item.ruleID, item.trigger}
		ordinals[okey]++
		locCopy := item.loc
		fp := model.SamplingFingerprint(item.ruleID, locCopy.Path, item.trigger, ordinals[okey])
		detail := item.detail
		if detail == "" {
			detail = item.trigger
		}
		evidence := []model.EvidenceItem{{
			Kind:            model.EvidenceInferred,
			Source:          item.source,
			Detail:          detail,
			RedactedExcerpt: item.excerpt,
		}}
		if len(item.callChain) > 0 {
			evidence = append(evidence, model.EvidenceItem{
				Kind:            model.EvidenceInferred,
				Source:          model.SourceCallChain,
				Detail:          "call_chain",
				RedactedExcerpt: strings.Join(item.callChain, " -> "),
			})
		} else if len(item.trace) > 0 && item.trace[0].Path != locCopy.Path {
			chain := make([]string, 0, len(item.trace)+1)
			for _, step := range item.trace {
				chain = append(chain, tracePosition(step))
			}
			chain = append(chain, tracePosition(locCopy))
			evidence = append(evidence, model.EvidenceItem{
				Kind:            model.EvidenceInferred,
				Source:          model.SourceOpengrep,
				Detail:          "call_chain",
				RedactedExcerpt: strings.Join(chain, " -> "),
			})
		}
		f := staticFinding(item.ruleID, "", &locCopy, fp, evidence...)
		surfaceID := item.surfaceID
		if surfaceID == "" {
			surfaceOrdinals[locCopy.Path]++
			surfaceID = model.SamplingIDForLanguage(item.lang, locCopy.Path, surfaceOrdinals[locCopy.Path])
		}
		f.SurfaceID = surfaceID
		if verify {
			f.DynamicStatus = model.NotApplicable
		}
		findings = append(findings, f)
	}
	return findings
}
