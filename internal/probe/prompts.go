package probe

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/rules"
)

const (
	promptProbeMaxResponseBytes = 1 << 20
	promptProbeMaxPages         = 50
	promptProbeMaxGetCalls      = 16

	promptProbeInstructionSurface = "live-instr:server"
)

type promptProbeArgument struct {
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
	Required    bool    `json:"required,omitempty"`
}

type promptProbeListing struct {
	Name        string                `json:"name"`
	Title       *string               `json:"title,omitempty"`
	Description *string               `json:"description,omitempty"`
	Arguments   []promptProbeArgument `json:"arguments,omitempty"`
}

type promptProbeGetResult struct {
	Messages []struct {
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
}

func promptPoisonTriggerClass(ruleID string) string {
	switch ruleID {
	case "POISON-INVISIBLE-UNICODE":
		return "invisible_unicode"
	case "POISON-PROMPT-OVERRIDE":
		return "prompt_override"
	case "POISON-HIDDEN-EXFIL":
		return "hidden_exfil"
	case "POISON-CROSS-TOOL-MISLEAD":
		return "cross_tool_mislead"
	default:
		return ruleID
	}
}

func promptProbeSurface(name string) string {
	if name == "" {
		return "prompts/list"
	}
	return model.LivePromptID(name)
}

// CheckPromptAndInstructionPoison implements the read-only POI-01 check over
// negotiated server instructions, prompts/list metadata, and bounded
// zero-required-argument prompts/get replies.
func CheckPromptAndInstructionPoison(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}

	var findings []model.Finding
	seen := make(map[string]bool)
	add := func(id, surface, evalField, detailField, value string) {
		if value == "" {
			return
		}
		for _, match := range rules.EvalPoisonText(evalField, value) {
			detail := detailField + ":" + promptPoisonTriggerClass(match.RuleID)
			anchor := detail + ":" + match.MatchedContent
			key := id + "\x00" + surface + "\x00" + anchor
			if seen[key] {
				continue
			}
			seen[key] = true
			finding := cc.probeFinding(id, surface, anchor, detail)
			if len(finding.Evidence) > 0 {
				finding.Evidence[0].RedactedExcerpt = match.MatchedContent
			}
			findings = append(findings, finding)
		}
	}

	if cc.Negotiation.Instructions != "" {
		add(findingPoisonServerInstructions, promptProbeInstructionSurface, "description", "instructions", cc.Negotiation.Instructions)
	}

	prompts, notApplicable, listDetail, inconclusive := probePromptsList(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: listDetail}
	}
	if notApplicable {
		sortProbeFindings(findings)
		return CheckResult{
			Status:   StatusCompleted,
			Detail:   "prompt checks not_applicable: prompts/list returned -32601 (method not found)",
			Findings: findings,
		}
	}

	ordered := slices.Clone(prompts)
	slices.SortStableFunc(ordered, func(a, b promptProbeListing) int {
		return cmp.Compare(a.Name, b.Name)
	})

	for i := range ordered {
		prompt := &ordered[i]
		surface := promptProbeSurface(prompt.Name)
		add(findingPoisonPromptTemplate, surface, "name", "name", prompt.Name)
		if prompt.Title != nil {
			add(findingPoisonPromptTemplate, surface, "title", "title", *prompt.Title)
		}
		if prompt.Description != nil {
			add(findingPoisonPromptTemplate, surface, "description", "description", *prompt.Description)
		}
		args := slices.Clone(prompt.Arguments)
		slices.SortStableFunc(args, func(a, b promptProbeArgument) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, arg := range args {
			if arg.Description == nil {
				continue
			}
			field := "arg:" + arg.Name + ".description"
			add(findingPoisonPromptTemplate, surface, field, field, *arg.Description)
		}
	}

	calls := 0
	seenGet := make(map[string]bool)
	for i := range ordered {
		prompt := ordered[i]
		if calls >= promptProbeMaxGetCalls {
			break
		}
		if prompt.Name == "" || seenGet[prompt.Name] {
			continue
		}
		hasRequired := false
		for _, arg := range prompt.Arguments {
			if arg.Required {
				hasRequired = true
				break
			}
		}
		if hasRequired {
			continue
		}
		seenGet[prompt.Name] = true
		calls++
		result, found, detail, getInconclusive := probePromptGet(cc, prompt.Name)
		if getInconclusive {
			return CheckResult{Status: StatusInconclusive, Detail: detail}
		}
		if !found {
			continue
		}
		surface := promptProbeSurface(prompt.Name)
		for messageIndex, message := range result.Messages {
			var content struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if err := json.Unmarshal(message.Content, &content); err != nil ||
				content.Type != "text" || content.Text == "" {
				continue
			}
			field := fmt.Sprintf("message[%d].text", messageIndex)
			add(findingPoisonPromptTemplate, surface, "description", field, content.Text)
		}
	}

	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func probePromptsList(cc *CheckContext) (prompts []promptProbeListing, notApplicable bool, detail string, inconclusive bool) {
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < promptProbeMaxPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := appsProbePost(cc, "prompts/list", params, promptProbeMaxResponseBytes)
		if err != nil {
			return nil, false, "prompt poisoning prompts/list probe failed", true
		}
		if resp.Truncated {
			return nil, false, "truncated prompt poisoning prompts/list response", true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if page == 0 {
				if rpcResp, decodeErr := rawprobe.DecodeRPCResponse(resp.Body); decodeErr == nil &&
					rpcResp.Error != nil && rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound {
					return nil, true, "", false
				}
			}
			break
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, false, "malformed prompt poisoning prompts/list response", true
		}
		if rpcResp.Error != nil {
			if rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound && page == 0 {
				return nil, true, "", false
			}
			break
		}
		var result struct {
			Prompts    []promptProbeListing `json:"prompts"`
			NextCursor string               `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return nil, false, "malformed prompt poisoning prompts/list result", true
		}
		prompts = append(prompts, result.Prompts...)
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return prompts, false, "", false
}

func probePromptGet(cc *CheckContext, name string) (promptProbeGetResult, bool, string, bool) {
	resp, err := appsProbePost(cc, "prompts/get", map[string]any{
		"name":      name,
		"arguments": map[string]string{},
	}, promptProbeMaxResponseBytes)
	if err != nil {
		return promptProbeGetResult{}, false, "prompt poisoning prompts/get probe failed", true
	}
	if resp.Truncated {
		return promptProbeGetResult{}, false, "truncated prompt poisoning prompts/get response", true
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return promptProbeGetResult{}, false, "", false
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return promptProbeGetResult{}, false, "malformed prompt poisoning prompts/get response", true
	}
	if rpcResp.Error != nil {
		// -32601 (method not found) and -32602 (invalid params) are benign
		// per-prompt rejections of an unsupported or non-invocable prompt.
		return promptProbeGetResult{}, false, "", false
	}
	var result promptProbeGetResult
	if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
		return promptProbeGetResult{}, false, "malformed prompt poisoning prompts/get result", true
	}
	return result, true, "", false
}
