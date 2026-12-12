package rules

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestLoopbackAliasTransportFindings(t *testing.T) {
	for _, host := range []string{"127.0.0.2", "[::1]", "localhost.", "LOCALHOST."} {
		got := EvaluateTransports([]model.TransportFact{{Kind: "sse", TransportID: "transport:py:a.py:sse#1", BindHost: &host}}, false)
		if len(got) != 2 || got[0].ID != missingAuth || got[1].ID != dnsRebinding {
			t.Fatalf("%s: %+v", host, got)
		}
	}
	for _, host := range []string{"localhost.example", "192.0.2.1", "::2"} {
		got := EvaluateTransports([]model.TransportFact{{Kind: "sse", TransportID: "transport:py:a.py:sse#1", BindHost: &host}}, false)
		if len(got) != 1 || got[0].ID != missingAuth {
			t.Fatalf("%s: %+v", host, got)
		}
	}
}

func TestSuppressedSSRFSinkNotInInventory(t *testing.T) {
	loc := model.Location{Path: "a.py", StartLine: 1, EndLine: 2, StartColumn: 1, EndColumn: 1}
	tool := model.ToolFact{ToolID: "py:a.py:read", Name: "read", SourceLocation: &loc}
	var hits []opengrep.SinkMatch
	for _, id := range []string{"ssrf-url", "ssrf-redirect-bypass"} {
		hits = append(hits, opengrep.SinkMatch{RuleID: id, ToolID: tool.ToolID, HandlerSpan: loc, Span: loc, CallSpan: loc, TaintedParameter: "url"})
	}
	r := Evaluate([]model.ToolFact{tool}, hits, false)
	if len(r.Inventory) != 1 || len(r.Inventory[0].InferredSinks) != 1 || r.Inventory[0].InferredSinks[0].RuleID != "ssrf-redirect-bypass" {
		t.Fatalf("duplicate sinks: %+v", r.Inventory)
	}
}
