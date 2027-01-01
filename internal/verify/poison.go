package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/rules"
)

const (
	poisonServerInstructions = "POISON-SERVER-INSTRUCTIONS"
	poisonPromptTemplate     = "POISON-PROMPT-TEMPLATE"

	poisonInvisibleRule = "POISON-INVISIBLE-UNICODE"
	poisonOverrideRule  = "POISON-PROMPT-OVERRIDE"
	poisonExfilRule     = "POISON-HIDDEN-EXFIL"
	poisonCrossToolRule = "POISON-CROSS-TOOL-MISLEAD"

	poisonTriggerInvisible = "invisible_unicode"
	poisonTriggerOverride  = "prompt_override"
	poisonTriggerExfil     = "hidden_exfil"
	poisonTriggerCrossTool = "cross_tool_mislead"

	liveInstructionSurfaceID = "live-instr:server"
	liveInstructionSurface   = "server"

	maxPromptGetCalls     = 16
	maxPromptRequiredArgs = 8
)

type livePromptResult struct {
	prompt mcpclient.LivePrompt
	result mcpclient.GetPromptResult
}

type livePoisonSurfaces struct {
	instructions         *string
	instructionsKnown    bool
	prompts              []mcpclient.LivePrompt
	promptResults        []livePromptResult
	promptsKnown         bool
	promptsAdvertised    bool
	promptsNotApplicable bool
}

func sessionSupportsPrompts(session Session) bool {
	if provider, ok := session.(interface{ SupportsPrompts() bool }); ok {
		return provider.SupportsPrompts()
	}
	_, ok := session.(interface {
		ListPrompts(context.Context) ([]mcpclient.LivePrompt, error)
	})
	return ok
}

func promptGetArguments(prompt mcpclient.LivePrompt) (map[string]string, bool) {
	args := make(map[string]string)
	required := 0
	for _, argument := range prompt.Arguments {
		if argument.Type != "" && argument.Type != "string" {
			return nil, false
		}
		if !argument.Required {
			continue
		}
		required++
		if required > maxPromptRequiredArgs || argument.Name == "" {
			return nil, false
		}
		args[argument.Name] = "sample"
	}
	return args, true
}

// captureLivePoisonSurfaces snapshots initialize.instructions, prompts/list,
// and bounded read-only prompts/get replies from one initialized session.
func captureLivePoisonSurfaces(ctx context.Context, session Session) (livePoisonSurfaces, error) {
	var surfaces livePoisonSurfaces
	if reader, ok := session.(interface{ ServerInstructions() *string }); ok {
		surfaces.instructionsKnown = true
		surfaces.instructions = reader.ServerInstructions()
	}
	lister, ok := session.(interface {
		ListPrompts(context.Context) ([]mcpclient.LivePrompt, error)
	})
	if !ok {
		return surfaces, nil
	}
	surfaces.promptsAdvertised = sessionSupportsPrompts(session)
	prompts, err := lister.ListPrompts(ctx)
	if err != nil {
		if errors.Is(err, mcpclient.ErrMethodNotSupported) {
			surfaces.promptsKnown = true
			surfaces.promptsNotApplicable = true
			return surfaces, nil
		}
		var rpcErr *mcpclient.RPCError
		if errors.As(err, &rpcErr) && rpcErr.Code == -32601 {
			surfaces.promptsKnown = true
			surfaces.promptsNotApplicable = true
			return surfaces, nil
		}
		if ctx != nil && ctx.Err() != nil {
			return surfaces, ctx.Err()
		}
		// Target-side prompt inventory failures leave prompt state unknown
		// instead of invalidating the whole verification inventory.
		surfaces.promptsKnown = false
		return surfaces, nil
	}
	surfaces.promptsKnown = true
	surfaces.prompts = prompts
	if !surfaces.promptsAdvertised {
		return surfaces, nil
	}
	getter, ok := session.(interface {
		GetPrompt(context.Context, string, map[string]string) (mcpclient.GetPromptResult, error)
	})
	if !ok {
		return surfaces, nil
	}
	ordered := slices.Clone(prompts)
	slices.SortFunc(ordered, func(a, b mcpclient.LivePrompt) int {
		return cmp.Compare(a.Name, b.Name)
	})
	calls := 0
	for _, prompt := range ordered {
		if calls >= maxPromptGetCalls {
			break
		}
		args, ok := promptGetArguments(prompt)
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return surfaces, err
		}
		calls++
		result, err := getter.GetPrompt(ctx, prompt.Name, args)
		if err != nil {
			var rpcErr *mcpclient.RPCError
			if errors.Is(err, mcpclient.ErrMethodNotSupported) || errors.As(err, &rpcErr) {
				continue
			}
			if ctx != nil && ctx.Err() != nil {
				return surfaces, ctx.Err()
			}
			continue
		}
		surfaces.promptResults = append(surfaces.promptResults, livePromptResult{prompt: prompt, result: result})
	}
	return surfaces, nil
}

func poisonTriggerClass(ruleID string) string {
	switch ruleID {
	case poisonInvisibleRule:
		return poisonTriggerInvisible
	case poisonOverrideRule:
		return poisonTriggerOverride
	case poisonExfilRule:
		return poisonTriggerExfil
	case poisonCrossToolRule:
		return poisonTriggerCrossTool
	default:
		return ruleID
	}
}

func isPoisonTriggerClass(value string) bool {
	switch value {
	case poisonTriggerInvisible, poisonTriggerOverride, poisonTriggerExfil, poisonTriggerCrossTool:
		return true
	default:
		return false
	}
}

func surfacePoisonFindingMetadata(ruleID string) model.Finding {
	if metadata, ok := rules.FindingMetadata(ruleID); ok {
		return metadata
	}
	metadata := model.Finding{
		ID:             ruleID,
		Family:         model.FamilyPoisoning,
		Severity:       model.High,
		Mappings:       model.Mappings{CWE: []string{"CWE-74", "CWE-116"}, OWASP: []string{"MCP03", "MCP06"}, CheckID: "POI-01"},
		NormativeLevel: model.NormativeMUST,
	}
	switch ruleID {
	case poisonServerInstructions:
		metadata.Title = "Poisoned or manipulative MCP server instructions"
		metadata.Summary = "Live MCP initialize instructions contain hidden Unicode or directive language that can override or mislead the client model."
		metadata.Remediation = "Remove hidden characters and manipulative directives from server instructions; describe server behavior plainly."
	case poisonPromptTemplate:
		metadata.Title = "Poisoned or manipulative MCP prompt template"
		metadata.Summary = "A live MCP prompt's metadata or returned message text contains hidden Unicode or directive language that can override or mislead the client model."
		metadata.Remediation = "Remove hidden characters and manipulative directives from prompt names, descriptions, arguments, and templates."
	}
	return metadata
}

func runtimeSurfacePoisonFinding(ruleID, surfaceID, surfaceName, field, normalized, detail, matched string) model.Finding {
	finding := surfacePoisonFindingMetadata(ruleID)
	finding.ID = ruleID
	finding.Origin, finding.StaticStatus, finding.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	finding.Confidence = model.ConfidenceHigh
	finding.ToolID = ""
	finding.SurfaceID = surfaceID
	finding.Fingerprint = model.LivePoisonFingerprint(ruleID, surfaceName, field, normalized)
	finding.Evidence = []model.EvidenceItem{{
		Kind:            model.EvidenceObserved,
		Source:          model.SourceMCPStdio,
		Detail:          detail,
		RedactedExcerpt: matched,
	}}
	return finding
}

type poisonObservation struct {
	findingID  string
	surfaceID  string
	surface    string
	kind       string
	field      string
	trigger    string
	matched    string
	normalized string
	detail     string
	consumed   bool
}

func appendPoisonObservations(dst []*poisonObservation, findingID, surfaceID, surfaceName, kind, field, evalField, text string) []*poisonObservation {
	for _, match := range rules.EvalPoisonText(evalField, text) {
		trigger := poisonTriggerClass(match.RuleID)
		dst = append(dst, &poisonObservation{
			findingID:  findingID,
			surfaceID:  surfaceID,
			surface:    surfaceName,
			kind:       kind,
			field:      field,
			trigger:    trigger,
			matched:    match.MatchedContent,
			normalized: report.NormalizeDocstring(text),
			detail:     field + ":" + trigger,
		})
	}
	return dst
}

func evaluateLivePoisonSurfaces(surfaces livePoisonSurfaces) []*poisonObservation {
	var observations []*poisonObservation
	if surfaces.instructionsKnown && surfaces.instructions != nil {
		observations = appendPoisonObservations(observations, poisonServerInstructions, liveInstructionSurfaceID,
			liveInstructionSurface, "instruction", "instructions", "description", *surfaces.instructions)
	}
	prompts := slices.Clone(surfaces.prompts)
	slices.SortFunc(prompts, func(a, b mcpclient.LivePrompt) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for _, prompt := range prompts {
		surfaceID := model.LivePromptID(prompt.Name)
		observations = appendPoisonObservations(observations, poisonPromptTemplate, surfaceID,
			prompt.Name, "prompt", "name", "name", prompt.Name)
		if prompt.Title != nil {
			observations = appendPoisonObservations(observations, poisonPromptTemplate, surfaceID,
				prompt.Name, "prompt", "title", "title", *prompt.Title)
		}
		if prompt.Description != nil {
			observations = appendPoisonObservations(observations, poisonPromptTemplate, surfaceID,
				prompt.Name, "prompt", "description", "description", *prompt.Description)
		}
		arguments := slices.Clone(prompt.Arguments)
		slices.SortFunc(arguments, func(a, b mcpclient.LivePromptArgument) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, argument := range arguments {
			if argument.Description == nil {
				continue
			}
			field := "arg:" + argument.Name + ".description"
			observations = appendPoisonObservations(observations, poisonPromptTemplate, surfaceID,
				prompt.Name, "prompt", field, field, *argument.Description)
		}
	}
	for _, promptResult := range surfaces.promptResults {
		surfaceID := model.LivePromptID(promptResult.prompt.Name)
		for index, message := range promptResult.result.Messages {
			text, ok := message.Text()
			if !ok {
				continue
			}
			field := fmt.Sprintf("message[%d].text", index)
			observations = appendPoisonObservations(observations, poisonPromptTemplate, surfaceID,
				promptResult.prompt.Name, "prompt", field, "description", text)
		}
	}
	return observations
}

func staticFindingEvidenceParts(finding model.Finding) (field, trigger, excerpt string) {
	for _, item := range finding.Evidence {
		index := strings.LastIndexByte(item.Detail, ':')
		if index < 0 || !isPoisonTriggerClass(item.Detail[index+1:]) {
			continue
		}
		field = item.Detail[:index]
		trigger = item.Detail[index+1:]
		if item.RedactedExcerpt != "" {
			excerpt = item.RedactedExcerpt
			return field, trigger, excerpt
		}
	}
	for _, item := range finding.Evidence {
		if excerpt == "" && item.RedactedExcerpt != "" {
			excerpt = item.RedactedExcerpt
		}
	}
	return field, trigger, excerpt
}

func fallbackPromptName(surfaceID string) string {
	if name, ok := strings.CutPrefix(surfaceID, "live-prompt:"); ok {
		return name
	}
	parts := strings.SplitN(surfaceID, ":", 4)
	if len(parts) != 4 || parts[0] != "prompt" {
		return ""
	}
	name := parts[3]
	if index := strings.LastIndexByte(name, '#'); index > 0 {
		if _, err := strconv.Atoi(name[index+1:]); err == nil {
			name = name[:index]
		}
	}
	return name
}

func confirmStaticPoisonFinding(finding *model.Finding, observation *poisonObservation) {
	finding.DynamicStatus = model.Confirmed
	finding.DynamicReason = nil
	evidence := model.EvidenceItem{
		Kind:            model.EvidenceObserved,
		Source:          model.SourceMCPStdio,
		Detail:          observation.detail,
		RedactedExcerpt: observation.matched,
	}
	if !slices.Contains(finding.Evidence, evidence) {
		finding.Evidence = append(finding.Evidence, evidence)
	}
}

func matchStaticPoisonObservation(finding *model.Finding, observations []*poisonObservation, kind, promptName string) bool {
	field, trigger, excerpt := staticFindingEvidenceParts(*finding)
	if trigger == "" {
		return false
	}
	var fallback *poisonObservation
	for _, observation := range observations {
		if observation.consumed || observation.kind != kind || observation.trigger != trigger {
			continue
		}
		if promptName != "" && observation.surface != promptName {
			continue
		}
		if excerpt != "" && observation.matched != excerpt {
			continue
		}
		if field != "" && observation.field == field {
			observation.consumed = true
			confirmStaticPoisonFinding(finding, observation)
			return true
		}
		if fallback == nil {
			fallback = observation
		}
	}
	if fallback != nil {
		fallback.consumed = true
		confirmStaticPoisonFinding(finding, fallback)
		return true
	}
	return false
}

// reconcilePromptAndInstructionPoison confirms matching static findings,
// resolves unreproduced ones, and emits runtime-confirmed findings for live-only
// instruction or prompt poisoning.
func reconcilePromptAndInstructionPoison(scan *model.ScanReport, surfaces livePoisonSurfaces) {
	observations := evaluateLivePoisonSurfaces(surfaces)
	promptNames := make(map[string]string, len(scan.Prompts))
	for _, prompt := range scan.Prompts {
		promptNames[prompt.PromptID] = prompt.Name
	}
	livePromptNames := make(map[string]bool, len(surfaces.prompts))
	for _, prompt := range surfaces.prompts {
		livePromptNames[prompt.Name] = true
	}
	changed := len(observations) > 0
	for i := range scan.Findings {
		finding := &scan.Findings[i]
		if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun {
			continue
		}
		switch finding.ID {
		case poisonServerInstructions:
			changed = true
			if !surfaces.instructionsKnown {
				finding.DynamicStatus = model.Skipped
				reason := model.DescriptionUnresolved
				finding.DynamicReason = &reason
				continue
			}
			if matchStaticPoisonObservation(finding, observations, "instruction", "") {
				continue
			}
			finding.DynamicStatus = model.NotReproduced
			finding.DynamicReason = nil
		case poisonPromptTemplate:
			changed = true
			if surfaces.promptsNotApplicable {
				finding.DynamicStatus = model.NotApplicable
				finding.DynamicReason = nil
				continue
			}
			if !surfaces.promptsKnown {
				finding.DynamicStatus = model.Skipped
				reason := model.DescriptionUnresolved
				finding.DynamicReason = &reason
				continue
			}
			promptName := promptNames[finding.SurfaceID]
			if promptName == "" {
				promptName = fallbackPromptName(finding.SurfaceID)
			}
			if promptName != "" && !livePromptNames[promptName] {
				finding.DynamicStatus = model.Skipped
				reason := model.ToolNotLive
				finding.DynamicReason = &reason
				continue
			}
			if matchStaticPoisonObservation(finding, observations, "prompt", promptName) {
				continue
			}
			finding.DynamicStatus = model.NotReproduced
			finding.DynamicReason = nil
		}
	}
	seen := make(map[string]bool)
	for _, observation := range observations {
		if observation.consumed {
			continue
		}
		finding := runtimeSurfacePoisonFinding(observation.findingID, observation.surfaceID,
			observation.surface, observation.field, observation.normalized, observation.detail, observation.matched)
		key := finding.Fingerprint + "\x00" + observation.detail + "\x00" + observation.matched
		if seen[key] {
			continue
		}
		seen[key] = true
		scan.Findings = append(scan.Findings, finding)
		changed = true
	}
	if changed {
		scan.Sort()
	}
}
