package python

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func TestTier3ReflectiveStdlibJSONRPCNegativeControl(t *testing.T) {
	const src = `import json
import sys


class StdlibMcpServer:
    def handle_request(self, req):
        method = req.get("method")
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"tools": []}}
        if method == "tools/call":
            name = req["params"]["name"]
            handler = getattr(self, "t_" + name, None)
            if handler is None:
                return {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32601}}
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": handler(req["params"].get("arguments", {}))}
        return {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32601}}

    def t_echo(self, arguments):
        return {"content": [{"type": "text", "text": str(arguments.get("text", ""))}]}
`
	result := extract(t, map[string]string{"stdlib_server.py": src})
	if len(result.ParseErrors) != 0 || len(result.Tools) != 0 || len(result.UnresolvedRegistrations) != 0 {
		t.Fatalf("zero-SDK reflection must not fabricate tools: tools=%+v parse=%+v gaps=%+v",
			result.Tools, result.ParseErrors, result.UnresolvedRegistrations)
	}
	want := []facts.MCPIndicator{{
		Registration: model.UnresolvedRegistration{
			Path:   "stdlib_server.py",
			Line:   10,
			Reason: facts.MCPManualDispatch,
		},
	}}
	if !slices.Equal(result.MCPIndicators, want) {
		t.Fatalf("indicators = %+v, want %+v", result.MCPIndicators, want)
	}
}
