package typescript_test

import "testing"

func TestNestedEnvHostFallbacks(t *testing.T) {
	for _, expr := range []string{
		`process.env.A || process.env.B || "0.0.0.0"`,
		`process.env.A ?? process.env.B ?? "0.0.0.0"`,
		`process.env.HOST ? process.env.HOST : "0.0.0.0"`,
	} {
		r := scan(t, map[string]string{"app.ts": `import express from "express";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express(); app.post("/mcp", (req,res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
app.listen(3000,` + expr + `);`})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "0.0.0.0" || r.Transports[0].BindHostSource != "env_default" {
			t.Fatalf("%s: %+v", expr, r)
		}
	}
}

func TestOAuthConfigReviewForms(t *testing.T) {
	for _, source := range []string{
		"import {} from '@modelcontextprotocol/sdk/server/auth.js';",
		"import {} from '@modelcontextprotocol/sdk/server/auth.ts';",
		"import {} from '@modelcontextprotocol/sdk/server/auth.mjs';",
		"app.get(`/.well-known/oauth-protected-resource`, handler);",
	} {
		r := scan(t, map[string]string{"app.ts": source + ` const cfg = {requirePKCE:false, redirect_uris:["https://*.example.test/cb"]};`})
		if len(r.ParseErrors) != 0 || !r.OAuthScopeDetected || len(r.OAuthConfigIssues) != 2 {
			t.Fatalf("%s: %+v", source, r)
		}
		seenRules := map[string]bool{}
		for _, iss := range r.OAuthConfigIssues {
			seenRules[iss.RuleID] = true
		}
		if !seenRules["TRANSPORT-OAUTH-INSECURE-CONFIG"] || !seenRules["TRANSPORT-OAUTH-OPEN-REDIRECT"] {
			t.Fatalf("%s: unexpected OAuth issue kinds %+v", source, r.OAuthConfigIssues)
		}
	}
	control := scan(t, map[string]string{"app.ts": "app.get(`/.well-known/${route}`, handler); const cfg = {requirePKCE:true, redirect_uris:['https://app.example.test/cb']};"})
	if control.OAuthScopeDetected || len(control.OAuthConfigIssues) != 0 {
		t.Fatal(control)
	}
}

func TestTruthyCORSCredentials(t *testing.T) {
	for _, tc := range []struct {
		value   string
		enabled bool
	}{
		{"true", true}, {"1", true}, {`"true"`, true}, {"false", false}, {"0", false}, {`""`, false},
	} {
		r := scan(t, map[string]string{"server.ts": `import express from "express";
import cors from "cors";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use(cors({origin:"*",credentials:` + tc.value + `}));
app.post("/mcp", (req,res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
app.listen(3000,"0.0.0.0");`})
		if len(r.Transports) != 1 || !r.Transports[0].WildcardCORS || r.Transports[0].CredentialsCORS != tc.enabled {
			t.Fatalf("%s: %+v", tc.value, r.Transports)
		}
	}
}

func TestRouterOnlyHostIsUnresolved(t *testing.T) {
	r := scan(t, map[string]string{"router.ts": `import express from "express";
import {StreamableHTTPServerTransport} from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const router = express.Router();
router.post("/mcp",(req,res) => new StreamableHTTPServerTransport({}).handleRequest(req,res));
`})
	if len(r.Transports) != 1 || !r.Transports[0].BindHostUnresolved {
		t.Fatalf("%+v", r.Transports)
	}
}
