package mcpclient

import (
	"encoding/json"
	"testing"
)

func TestInitializeWithClientInfo(t *testing.T) {
	p := newPeer(t)
	done := async(func() error {
		return p.client.InitializeWithClientInfo(t.Context(), "claude-desktop", "1.0.0")
	})
	msg := p.read(t)
	if msg.Method != "initialize" {
		t.Fatalf("unexpected handshake method %q", msg.Method)
	}
	var params struct {
		Version string         `json:"protocolVersion"`
		Info    implementation `json:"clientInfo"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		t.Fatal(err)
	}
	if params.Version != "2025-11-25" || params.Info.Name != "claude-desktop" || params.Info.Version != "1.0.0" {
		t.Fatalf("unexpected client info handshake %+v", params)
	}
	p.result(t, msg.ID, `{"protocolVersion":"2025-11-25"}`)
	initialized := p.read(t)
	if initialized.Method != "notifications/initialized" || initialized.ID != nil {
		t.Fatalf("unexpected initialized notification %+v", initialized)
	}
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestListWithMetaPagination(t *testing.T) {
	p := newPeer(t)
	p.initialize(t)
	meta := map[string]any{"progressToken": "telltale-rp-1", "clientRole": "autonomous-agent"}
	checkMeta := func(req envelope, method string, wantCursor string) {
		t.Helper()
		var params struct {
			Cursor *string        `json:"cursor"`
			Meta   map[string]any `json:"_meta"`
		}
		if req.Method != method || json.Unmarshal(req.Params, &params) != nil {
			t.Fatalf("unexpected request %+v", req)
		}
		if (params.Cursor == nil) != (wantCursor == "") || params.Cursor != nil && *params.Cursor != wantCursor {
			t.Fatalf("cursor = %v, want %q", params.Cursor, wantCursor)
		}
		if params.Meta["progressToken"] != "telltale-rp-1" || params.Meta["clientRole"] != "autonomous-agent" {
			t.Fatalf("missing _meta on %s: %+v", method, params.Meta)
		}
	}

	type toolsOutcome struct {
		tools []LiveTool
		err   error
	}
	toolsDone := async(func() toolsOutcome {
		tools, err := p.client.ListToolsWithMeta(t.Context(), meta)
		return toolsOutcome{tools, err}
	})
	first := p.read(t)
	checkMeta(first, "tools/list", "")
	p.result(t, first.ID, `{"tools":[{"name":"one","inputSchema":{"type":"object"}}],"nextCursor":"page-2"}`)
	second := p.read(t)
	checkMeta(second, "tools/list", "page-2")
	p.result(t, second.ID, `{"tools":[{"name":"two","inputSchema":{"type":"object"}}]}`)
	tools := receive(t, toolsDone)
	if tools.err != nil || len(tools.tools) != 2 || tools.tools[1].Name != "two" {
		t.Fatalf("ListToolsWithMeta: %v %+v", tools.err, tools.tools)
	}

	type resourcesOutcome struct {
		resources []LiveResource
		err       error
	}
	resourcesDone := async(func() resourcesOutcome {
		resources, err := p.client.ListResourcesWithMeta(t.Context(), meta)
		return resourcesOutcome{resources, err}
	})
	resourceReq := p.read(t)
	checkMeta(resourceReq, "resources/list", "")
	p.result(t, resourceReq.ID, `{"resources":[{"uri":"fixture://one","name":"one"}]}`)
	resources := receive(t, resourcesDone)
	if resources.err != nil || len(resources.resources) != 1 || resources.resources[0].URI != "fixture://one" {
		t.Fatalf("ListResourcesWithMeta: %v %+v", resources.err, resources.resources)
	}
}
