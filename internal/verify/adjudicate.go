package verify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
)

const (
	behavioralAnomalyKind          = "silent_adversarial_acceptance"
	behavioralAnomalySummary       = "Tool returned success without an oracle hit on manifestly adversarial input."
	adjudicationTextLimit          = oracleByteLimit
	maxAdjudicationTokens          = 65536
	adjudicationEnvironmentPrefix  = "TELLTALE_CANARY_"
	adjudicationEnvironmentPattern = `TELLTALE_CANARY_[0-9a-f]{8}`
)

var adjudicationEnvironmentKey = regexp.MustCompile(adjudicationEnvironmentPattern)

// Adjudicator tracks source attribution and behavioral expectations across the
// completed probes of one hypothesis. It never upgrades a finding to confirmed;
// silent adversarial acceptance is reported only when the hypothesis ends
// not_reproduced.
type Adjudicator struct {
	silentAcceptCount int
	firstPayload      string
	attribution       model.SourceAttribution
}

// ObserveTool evaluates one completed tool probe along both adjudication axes.
func (a *Adjudicator) ObserveTool(payload string, reply mcpclient.CallResult, rpcErr *mcpclient.RPCError, oracleHit bool) {
	a.observe(payload, callResultText(reply), reply.IsError, rpcErr, oracleHit)
}

// ObserveResource evaluates one completed resource probe along both axes.
func (a *Adjudicator) ObserveResource(payload string, reply mcpclient.ReadResourceResult, rpcErr *mcpclient.RPCError, oracleHit bool) {
	a.observe(payload, resourceResultText(reply), false, rpcErr, oracleHit)
}

func (a *Adjudicator) observe(payload, responseText string, isError bool, rpcErr *mcpclient.RPCError, oracleHit bool) {
	if a == nil {
		return
	}
	attribution := sourceAttribution(payload, responseText, oracleHit)
	if rpcErr != nil || isError || oracleHit {
		return
	}
	if !manifestlyAdversarialPayload(payload) {
		return
	}
	if a.silentAcceptCount == 0 {
		a.firstPayload = payload
		if attribution == model.AttributionEchoOnly {
			a.attribution = model.AttributionEchoOnly
		} else {
			a.attribution = model.AttributionNone
		}
	}
	a.silentAcceptCount++
}

// FinalizeNotReproduced returns the additive behavioral anomaly and evidence
// record when silent adversarial acceptance was observed and no oracle fired.
func (a *Adjudicator) FinalizeNotReproduced() (*model.BehavioralAnomaly, []model.EvidenceItem) {
	if a == nil || a.silentAcceptCount == 0 {
		return nil, nil
	}
	attribution := a.attribution
	if attribution == "" {
		attribution = model.AttributionNone
	}
	anomaly := &model.BehavioralAnomaly{
		Kind:              behavioralAnomalyKind,
		Summary:           behavioralAnomalySummary,
		ProbeCount:        a.silentAcceptCount,
		SamplePayload:     a.firstPayload,
		SourceAttribution: attribution,
	}
	evidence := []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceMCPStdio,
		Detail: fmt.Sprintf("behavioral_anomaly=%s source_attribution=%s probes=%d", anomaly.Kind, anomaly.SourceAttribution, anomaly.ProbeCount),
	}}
	return anomaly, evidence
}

func notReproducedResult(adjudicator *Adjudicator) VerificationResult {
	anomaly, evidence := adjudicator.FinalizeNotReproduced()
	return VerificationResult{Status: model.NotReproduced, Evidence: evidence, BehavioralAnomaly: anomaly}
}

func sourceAttribution(payload, responseText string, oracleHit bool) model.SourceAttribution {
	if oracleHit {
		return model.AttributionOracle
	}
	if payload != "" && responseText != "" && strings.Contains(responseText, payload) {
		return model.AttributionEchoOnly
	}
	return model.AttributionNone
}

func manifestlyAdversarialPayload(payload string) bool {
	if payload == "" {
		return false
	}
	if adjudicationEnvironmentKey.MatchString(payload) || strings.Contains(payload, adjudicationEnvironmentPrefix) {
		return true
	}
	if strings.ContainsAny(payload, ";|&$`<>\n\r") {
		return true
	}
	for _, marker := range []string{
		"../", "..\\", "....//", "..././",
		"/restricted/", "/restricted-mut/", "/workspace-telltale/",
		".telltale-cmd-",
		"198.51.100.", "203.0.113.", "192.0.2.", "169.254.169.254",
		"__import__(", "require(", "process.mainModule", "globalThis.process",
	} {
		if strings.Contains(payload, marker) {
			return true
		}
	}
	if len(payload) <= 8192 {
		if raw, err := base64.StdEncoding.DecodeString(payload); err == nil &&
			(bytes.Contains(raw, []byte("/restricted/")) || bytes.Contains(raw, []byte(".telltale-cmd-"))) {
			return true
		}
	}
	return payload == "-delete" || payload == "--pre=rm"
}

func callResultText(reply mcpclient.CallResult) string {
	var out strings.Builder
	for _, raw := range reply.Content {
		if out.Len() >= adjudicationTextLimit {
			break
		}
		var item struct {
			Text     string `json:"text"`
			Resource struct {
				Text string `json:"text"`
			} `json:"resource"`
		}
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		appendAdjudicationText(&out, item.Text)
		appendAdjudicationText(&out, item.Resource.Text)
	}
	if out.Len() < adjudicationTextLimit {
		appendJSONStringValues(&out, reply.StructuredContent)
	}
	if out.Len() == 0 && len(reply.RawFrame) > 0 {
		appendJSONStringValues(&out, reply.RawFrame)
	}
	return out.String()
}

func resourceResultText(reply mcpclient.ReadResourceResult) string {
	var out strings.Builder
	for _, item := range reply.Contents {
		if out.Len() >= adjudicationTextLimit {
			break
		}
		if item.Text != nil {
			appendAdjudicationText(&out, *item.Text)
		}
	}
	if out.Len() == 0 && len(reply.RawFrame) > 0 {
		appendJSONStringValues(&out, reply.RawFrame)
	}
	return out.String()
}

func appendAdjudicationText(out *strings.Builder, text string) {
	if text == "" || out.Len() >= adjudicationTextLimit {
		return
	}
	remaining := adjudicationTextLimit - out.Len()
	if len(text) > remaining {
		text = text[:remaining]
	}
	out.WriteString(text)
	if out.Len() < adjudicationTextLimit {
		out.WriteByte('\n')
	}
}

func appendJSONStringValues(out *strings.Builder, raw []byte) {
	if len(raw) == 0 || out.Len() >= adjudicationTextLimit {
		return
	}
	if len(raw) > adjudicationTextLimit {
		raw = raw[:adjudicationTextLimit]
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for tokens := 0; tokens < maxAdjudicationTokens && out.Len() < adjudicationTextLimit; tokens++ {
		token, err := dec.Token()
		if err != nil {
			return
		}
		if value, ok := token.(string); ok {
			appendAdjudicationText(out, value)
		}
	}
}
