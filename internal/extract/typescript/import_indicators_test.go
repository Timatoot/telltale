package typescript_test

import "testing"

func TestNonServerImportsDoNotCreateCoverageGaps(t *testing.T) {
	for _, source := range []string{
		`import type {Tool} from "unknown-mcp-server";`,
		`import {type Tool, type Server} from "unknown-mcp-server";`,
		`import {Button} from "@mcp-ui-kit/components";`,
		`import {Client} from "mcp-client";`,
		`import type {McpServer} from "@modelcontextprotocol/server";`,
	} {
		r := scan(t, map[string]string{"app.ts": source})
		if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 || len(r.MCPIndicators) != 0 {
			t.Fatalf("%s: %+v", source, r)
		}
	}
}

func TestRuntimeUnknownServerImportsRetainCoverageGaps(t *testing.T) {
	for _, source := range []string{
		`import {Server} from "unknown-mcp-server";`,
		`import {type Tool, Server} from "unknown-mcp-server";`,
		`import "unknown-mcp-server";`,
	} {
		r := scan(t, map[string]string{"app.ts": source})
		if len(r.ParseErrors) != 0 || len(r.MCPIndicators) != 1 || r.MCPIndicators[0].Registration.Reason != "unsupported_mcp_framework" {
			t.Fatalf("%s: %+v", source, r)
		}
	}
}
