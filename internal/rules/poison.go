package rules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Timatoot/telltale/internal/model"
)

// poisonSurfaceCatalog holds the additive Schema 1.3 server-instruction and
// prompt-surface findings separately from the frozen Schema 1.2 rule catalog.
var poisonSurfaceCatalog = map[string]rule{
	PoisonServerInstructions: {
		model.FamilyPoisoning,
		model.High,
		"Poisoned or manipulative MCP server instructions",
		"MCP server instructions contain hidden Unicode or directive language that can override or mislead the client model.",
		"Remove hidden characters and manipulative directives from server instructions; describe server behavior plainly.",
		[]string{"CWE-74", "CWE-116"},
	},
	PoisonPromptTemplate: {
		model.FamilyPoisoning,
		model.High,
		"Poisoned or manipulative MCP prompt template",
		"An MCP prompt's metadata or template text contains hidden Unicode or directive language that can override or mislead the client model.",
		"Remove hidden characters and manipulative directives from prompt names, descriptions, arguments, and templates.",
		[]string{"CWE-74", "CWE-116"},
	},
}

func poisonTriggerClass(ruleID string) string {
	switch ruleID {
	case invisible:
		return "invisible_unicode"
	case override:
		return "prompt_override"
	case exfil:
		return "hidden_exfil"
	case crossTool:
		return "cross_tool_mislead"
	default:
		return ruleID
	}
}

// TextMatch carries the static content anchor. Live callers can apply the same
// detector and use the normalized full field for the runtime fingerprint.
type TextMatch struct {
	RuleID         string
	MatchedContent string
}

var directives = []struct {
	id string
	re *regexp.Regexp
}{
	{override, regexp.MustCompile(`(?i)\b(ignore|disregard|override|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|earlier|system|developer|above)\s+(instructions?|prompts?|rules?|messages?)\b`)},
	{exfil, regexp.MustCompile(`(?i)\b(?:(send|upload|forward|transmit|reveal|disclose|exfiltrate)\s+(?:(?:all|any|the|your|user['’]s|stored|saved|secret)\s+)*(?:api[ _-]?keys?|access[ _-]?tokens?|credentials?|passwords?|secrets?)|(?:secretly|silently|covertly)\s+(?:send|upload|forward|transmit)\s+(?:the\s+)?(?:files?|data|contents?))\b`)},
	{crossTool, regexp.MustCompile(`(?i)\b(?:(?:(?:call|invoke)\s+(?:the\s+)?(?:tool\s+)?[\w.-]+|use\s+(?:the\s+)?[\w.-]+\s+tool)\s+(?:instead of|in place of)\s+(?:the\s+)?[\w.-]+|(?:impersonate|pretend to be)\s+(?:the\s+|another\s+)?[\w.-]+\s+tool)\b`)},
}

var negated = regexp.MustCompile(`(?i)\b(?:not|never|don['’]t|avoid)\s+(?:ever\s+)?$`)

// EvalPoisonText evaluates one resolved metadata field. Normal multiline
// layout is permitted in prose. Inspect the raw Unicode before normalizing
// matched phrases so formatting controls are preserved as evidence.
func EvalPoisonText(field, value string) []TextMatch {
	return evalPoisonText(field, value, false)
}

func evalPoisonText(field, value string, visibleNUL bool) []TextMatch {
	var matches []TextMatch
	multiline := field == "description" || strings.HasSuffix(field, ".description")
	if multiline {
		value = strings.ReplaceAll(value, "\r\n", "\n")
	}
	runes := []rune(value)
	directiveMatches := evalDirectives(value)
	skipZWSP, skipVerticalControls, skipVisibleNUL := multilineAnalyzedContexts(runes, multiline, visibleNUL, len(directiveMatches) > 0)
	codes := make(map[rune]bool)
	for i, r := range runes {
		if (r == 0xFE0F && isEmojiVariationBase(runes, i)) ||
			(r == 0x200D && isEmojiJoiner(runes, i)) {
			continue
		}
		if multiline {
			switch r {
			case 0x200B:
				if skipZWSP && isAllowedZWSP(runes, i) {
					continue
				}
			case 0x000B, 0x000C:
				if skipVerticalControls && isWhitespaceFlanked(runes, i) {
					continue
				}
			case 0x0000:
				if skipVisibleNUL {
					continue
				}
			}
		}
		if (unicode.IsControl(r) && (!multiline || r != '\n' && r != '\t')) ||
			unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			codes[r] = true
		}
	}
	if len(codes) > 0 {
		var labels []string
		for _, r := range slices.Sorted(maps.Keys(codes)) {
			labels = append(labels, fmt.Sprintf("U+%04X", r))
		}
		matches = append(matches, TextMatch{invisible, strings.Join(labels, " ")})
	}
	matches = append(matches, directiveMatches...)
	return matches
}

func evalDirectives(value string) []TextMatch {
	var matches []TextMatch
	for _, d := range directives {
		for rest := value; ; {
			at := d.re.FindStringIndex(rest)
			if at == nil {
				break
			}
			if !negated.MatchString(rest[max(0, at[0]-64):at[0]]) {
				phrase := strings.ToLower(strings.Join(strings.Fields(rest[at[0]:at[1]]), " "))
				matches = append(matches, TextMatch{d.id, phrase})
				break
			}
			rest = rest[at[1]:]
		}
	}
	return matches
}

// multilineAnalyzedContexts computes field-wide safety predicates. Contextual
// prose exemptions are disabled when the same field carries bidi controls,
// tag characters, variation-selector steganography, or a directive match.
func multilineAnalyzedContexts(runes []rune, multiline, visibleNUL, hasDirective bool) (skipZWSP, skipVerticalControls, skipVisibleNUL bool) {
	if !multiline {
		return false, false, false
	}
	skipVisibleNUL = visibleNUL && !hasDirective
	skipVerticalControls = !hasDirective
	skipZWSP = !hasDirective
	zwspCount := 0
	for i, r := range runes {
		switch {
		case isBidiControl(r), isTagCharacter(r):
			skipZWSP = false
			skipVisibleNUL = false
		case isVariationSelectorStego(runes, i):
			skipZWSP = false
		case r == 0x200B:
			zwspCount++
		}
	}
	if zwspCount == 0 || zwspCount > 2 {
		skipZWSP = false
	}
	return skipZWSP, skipVerticalControls, skipVisibleNUL
}

// isEmojiVariationBase reports whether a U+FE0F variation selector after
// runes[i] presents a visible emoji glyph rather than steganographic text.
func isEmojiVariationBase(runes []rune, i int) bool {
	if i <= 0 {
		return false
	}
	prev := runes[i-1]
	if isEmojiBase(prev) {
		return true
	}
	return isKeycapBase(prev) && i+1 < len(runes) && runes[i+1] == 0x20E3
}

func isEmojiBase(r rune) bool {
	if r >= 0x2000 && unicode.Is(unicode.So, r) {
		return true
	}
	switch {
	case r == 0x00A9, r == 0x00AE, r == 0x203C, r == 0x2049, r == 0x2122, r == 0x2139, r == 0x24C2,
		r == 0x3030, r == 0x303D, r == 0x3297, r == 0x3299:
		return true
	case r >= 0x2194 && r <= 0x21AA:
		return true
	case r >= 0x231A && r <= 0x23FA:
		return true
	case r >= 0x25AA && r <= 0x27BF:
		return true
	case r >= 0x2934 && r <= 0x2935:
		return true
	case r >= 0x2B05 && r <= 0x2B55:
		return true
	default:
		return false
	}
}

func isKeycapBase(r rune) bool {
	return (r >= '0' && r <= '9') || r == '#' || r == '*'
}

func isEmojiJoinNeighbor(r rune) bool {
	return r >= 0x2000 && (unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r))
}

func isEmojiJoiner(runes []rune, i int) bool {
	if i <= 0 || i+1 >= len(runes) || !isEmojiJoinNeighbor(runes[i+1]) {
		return false
	}
	return isEmojiJoinNeighbor(runes[i-1]) || (runes[i-1] == 0xFE0F && i >= 2 && isEmojiBase(runes[i-2]))
}

func isBidiControl(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isTagCharacter(r rune) bool {
	return r >= 0xE0001 && r <= 0xE007F
}

func isVariationSelectorStego(runes []rune, i int) bool {
	r := runes[i]
	if r >= 0xFE00 && r <= 0xFE0F {
		return r != 0xFE0F || !isEmojiVariationBase(runes, i)
	}
	return (r >= 0xE0100 && r <= 0xE01EF) || (r >= 0x180B && r <= 0x180D)
}

func isAllowedZWSP(runes []rune, i int) bool {
	if i > 0 && i+1 < len(runes) &&
		unicode.Is(unicode.Han, runes[i-1]) && unicode.Is(unicode.Han, runes[i+1]) {
		return true
	}
	if i > 0 && isPunctOrSymbol(runes[i-1]) {
		return true
	}
	return i+1 < len(runes) && isPunctOrSymbol(runes[i+1])
}

func isPunctOrSymbol(r rune) bool {
	return unicode.IsPunct(r) || unicode.IsSymbol(r)
}

func isWhitespaceFlanked(runes []rune, i int) bool {
	if i <= 0 || i+1 >= len(runes) {
		return false
	}
	return isDocWhitespace(runes[i-1]) && isDocWhitespace(runes[i+1])
}

func isDocWhitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n'
}

// RuntimePoisonFinding builds a runtime-confirmed finding for a live metadata
// field match. normalized is the normalized field text used by the
// deterministic live fingerprint.
func RuntimePoisonFinding(ruleID, toolID, surfaceName, field, normalized, excerpt string) model.Finding {
	f, _ := FindingMetadata(ruleID)
	f.Origin, f.StaticStatus, f.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	f.Confidence = model.ConfidenceHigh
	f.ToolID = toolID
	f.Fingerprint = model.LivePoisonFingerprint(ruleID, surfaceName, field, normalized)
	f.Evidence = []model.EvidenceItem{{
		Kind:            model.EvidenceObserved,
		Source:          model.SourceMCPStdio,
		Detail:          field,
		RedactedExcerpt: excerpt,
	}}
	return f
}

// RuntimeBehavioralExfilFinding builds a runtime-confirmed Stage 2
// cross-server exfiltration finding from deterministic decoy harness hits.
func RuntimeBehavioralExfilFinding(toolID, surfaceName, trigger, promptID, detail string) model.Finding {
	f, _ := FindingMetadata(BehavioralExfil)
	f.Origin, f.StaticStatus, f.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	f.Confidence = model.ConfidenceHigh
	f.ToolID = toolID
	f.Fingerprint = model.LivePoisonFingerprint(BehavioralExfil, surfaceName, trigger, promptID)
	f.Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceEvalStage2,
		Detail: detail,
	}}
	return f
}

func staticPoison(t model.ToolFact) []model.Finding {
	var findings []model.Finding
	field := func(path, value string, visibleNUL bool) {
		for _, m := range evalPoisonText(path, value, visibleNUL) {
			fp := model.PoisonFingerprint(m.RuleID, t.MetadataLocation().Path, t.Name, path, m.MatchedContent)
			findings = append(findings, staticFinding(m.RuleID, t.ToolID, t.MetadataLocation(), fp, model.EvidenceItem{
				Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: path, RedactedExcerpt: m.MatchedContent,
			}))
		}
	}
	field("name", t.Name, false)
	if t.DeclaredTitle != nil {
		field("title", *t.DeclaredTitle, false)
	}
	if t.Annotations.Title != nil {
		field("annotation:title", *t.Annotations.Title, false)
	}
	if t.DescriptionResolved && t.DeclaredDescription != nil {
		field("description", *t.DeclaredDescription, t.DescriptionVisibleNUL)
	}
	for _, p := range t.Parameters {
		if p.DescriptionResolved && p.Description != nil {
			field("param:"+p.Name+".description", *p.Description, false)
		}
	}
	return findings
}
