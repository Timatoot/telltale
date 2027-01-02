package typescript_test

import (
	"os"
	"testing"

	"github.com/Timatoot/telltale/internal/rules"
)

func TestTransportMiddlewareRejections(t *testing.T) {
	const before = `
import express from "express";
import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) {
`
	const after = `
  }
  next();
});
app.post("/mcp", (req, res) => new Http({enableDnsRebindingProtection: true}).handleRequest(req, res));
app.listen(3000, "0.0.0.0");
`
	for _, tc := range []struct {
		name, rejection string
		protected       bool
	}{
		{"chained JSON", `return res.status(401).json({error: "unauthorized"});`, true},
		{"chained text", `return res.status(401).text("unauthorized");`, true},
		{"chained body and code", `return res.code(403).body("forbidden");`, true},
		{"send and return", `res.status(401).json({error: "unauthorized"}); /* done */ return;`, true},
		{"logging and return", `console.log("unauthorized"); return;`, false},
		{"status alone and return", `res.status(401); return;`, false},
		{"success and return", `res.status(200).json({}); return;`, false},
		{"send and fall through", `res.status(401).json({});`, false},
		{"dispatch then send", `next(); res.status(401).json({}); return;`, false},
		{"send then dispatch", `res.status(401).json({}); return next();`, false},
		{"dispatch in response", `res.status(401).json(next()); return;`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": before + tc.rejection + after})
			clean(t, r)
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.protected {
				t.Fatal(r.Transports)
			}
			findings := rules.EvaluateTransports(r.Transports, false)
			if tc.protected && len(findings) != 0 ||
				!tc.protected && (len(findings) != 1 || findings[0].ID != "TRANSPORT-UNAUTH-EXPOSED") {
				t.Fatal(findings)
			}
		})
	}
}

func TestTSDNSRebindingExplicitExtensions(t *testing.T) {
	readFixture := func(t *testing.T, name string) string {
		t.Helper()
		var data []byte
		var err error
		switch name {
		case "vuln.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/vuln.ts")
		case "benign.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/benign.ts")
		case "cli_vuln.ts":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/cli_vuln.ts")
		default:
			t.Fatalf("unknown fixture %q", name)
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	t.Run("fixtures", func(t *testing.T) {
		vuln := scan(t, map[string]string{"vuln.ts": readFixture(t, "vuln.ts")})
		clean(t, vuln)
		if len(vuln.Transports) != 3 {
			t.Fatalf("got %d transports, want 3: %+v", len(vuln.Transports), vuln.Transports)
		}
		for i, tr := range vuln.Transports {
			if !tr.AuthDetected || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
				t.Fatalf("transport %d unexpected: %+v", i, tr)
			}
		}
		if !vuln.Transports[0].DNSRebindingDisabledExplicit || vuln.Transports[0].WildcardAllowedHosts ||
			vuln.Transports[1].DNSRebindingDisabledExplicit || !vuln.Transports[1].WildcardAllowedHosts ||
			vuln.Transports[2].DNSRebindingDisabledExplicit || !vuln.Transports[2].WildcardAllowedHosts {
			t.Fatalf("unexpected vuln flags: %+v", vuln.Transports)
		}
		hits := rules.EvaluateTransports(vuln.Transports, false)
		wantAnchors := []string{"dns_rebinding_disabled", "wildcard_allowed_hosts", "wildcard_allowed_hosts"}
		if len(hits) != len(wantAnchors) {
			t.Fatalf("got findings %+v, want %d", hits, len(wantAnchors))
		}
		for i, hit := range hits {
			if hit.ID != "TRANSPORT-DNS-REBINDING" || len(hit.Evidence) != 1 || hit.Evidence[0].Detail != wantAnchors[i] {
				t.Fatalf("finding %d = %+v", i, hit)
			}
		}

		benign := scan(t, map[string]string{"benign.ts": readFixture(t, "benign.ts")})
		clean(t, benign)
		if len(benign.Transports) != 1 {
			t.Fatalf("unexpected benign extraction: %+v", benign)
		}
		tr := benign.Transports[0]
		if !tr.DNSRebindingProtected || tr.DNSRebindingDisabledExplicit || tr.WildcardAllowedHosts {
			t.Fatalf("unexpected benign flags: %+v", tr)
		}
		if hits := rules.EvaluateTransports(benign.Transports, false); len(hits) != 0 {
			t.Fatalf("benign fixture emitted findings: %+v", hits)
		}

		cli := scan(t, map[string]string{"cli_vuln.ts": readFixture(t, "cli_vuln.ts")})
		clean(t, cli)
		if len(cli.Transports) != 1 || !cli.Transports[0].WildcardAllowedHosts {
			t.Fatalf("unexpected CLI extraction: %+v", cli)
		}
		hits = rules.EvaluateTransports(cli.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-DNS-REBINDING" || hits[0].Evidence[0].Detail != "wildcard_allowed_hosts" {
			t.Fatalf("unexpected CLI findings: %+v", hits)
		}
	})

	for _, form := range []string{
		`const args = ["server.js", "--allowed-hosts", "*"];`,
		`const args = ["server.js", "--allowed-hosts=*"];`,
		`const args = "server.js --allowed-hosts *";`,
		`const args = "server.js --allowed-hosts=*";`,
	} {
		t.Run("CLI form "+form, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": `
import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
` + form + `
const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) return res.sendStatus(401);
  next();
});
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
`})
			clean(t, r)
			if len(r.Transports) != 1 || !r.Transports[0].WildcardAllowedHosts {
				t.Fatalf("unexpected extraction: %+v", r)
			}
		})
	}

	t.Run("FastMCP httpStream config flags", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": `
import { FastMCP } from "fastmcp";
function checkAuth(req: any) { return true; }
const server = new FastMCP({ authenticate: checkAuth });
server.start({ transportType: "httpStream", httpStream: { host: "127.0.0.1", enableDnsRebindingProtection: false } });
`})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingDisabledExplicit {
			t.Fatalf("unexpected extraction: %+v", r)
		}
	})
}

func TestTransportFixtures(t *testing.T) {
	for _, ext := range []string{"ts", "js"} {
		for _, tc := range []struct {
			fixture, host   string
			auth, dns, cors bool
			findings        int
		}{
			{"transport_auth_benign", "0.0.0.0", true, true, false, 0},
			{"transport_auth_vuln", "127.0.0.1", false, false, true, 3},
		} {
			t.Run(ext+"/"+tc.fixture, func(t *testing.T) {
				src, err := os.ReadFile("../../../testdata/fixtures/" + tc.fixture + "/src/index.ts")
				if err != nil {
					t.Fatal(err)
				}
				file := "app." + ext
				r := scan(t, map[string]string{file: string(src)})
				if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
					t.Fatal(r)
				}
				tr := r.Transports[0]
				if tr.TransportID != "transport:"+ext+":"+file+":streamable_http#1" || tr.BindHost == nil || *tr.BindHost != tc.host || tr.AuthDetected != tc.auth || tr.DNSRebindingProtected != tc.dns || tr.WildcardCORS != tc.cors {
					t.Fatalf("%+v", tr)
				}
				if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != tc.findings {
					t.Fatal(hits)
				}
			})
		}
	}
}

func TestTransportConstructors(t *testing.T) {
	r := scan(t, map[string]string{"app.js": `
const { StdioServerTransport: Pipes } = require("@modelcontextprotocol/sdk/server/stdio.js");
const { SSEServerTransport } = require("@modelcontextprotocol/sdk/server/sse.js");
const { FastMCP } = require("fastmcp");
new Pipes();
new SSEServerTransport("/sse",res);
const server = new FastMCP({});
server.start({transportType:"httpStream",httpStream:{host:"::"}});
server.start({transportType:"sse",sse:{host:host}});
server.start({transportType:"stdio"});
function unrelated(Pipes){new Pipes();}
unrelated.start({transportType:"sse"});
`})
	want := []string{"stdio", "sse", "streamable_http", "sse", "stdio"}
	if len(r.Transports) != len(want) || len(r.ParseErrors) != 0 {
		t.Fatal(r)
	}
	for i, tr := range r.Transports {
		if tr.Kind != want[i] {
			t.Fatal(tr)
		}
	}
	if tr := r.Transports[2]; tr.BindHost == nil || *tr.BindHost != "::" || !r.Transports[3].BindHostUnresolved {
		t.Fatal(r.Transports)
	}
}

func TestTransportRouteScope(t *testing.T) {
	r := scan(t, map[string]string{"app.ts": `
import express from "express";
import {SSEServerTransport as SSE} from "@modelcontextprotocol/sdk/server/sse.js";
const app=express();
app.use("/admin",(req,res,next)=>{if (!req.headers.authorization) return res.sendStatus(401); next();});
app.get("/sse",(req,res)=>{
 if (!allowed.includes(req.headers.origin)) return res.sendStatus(403);
 res.setHeader("Access-Control-Allow-Origin","*");
 return new SSE("/messages",res);
});
app.listen(8000,"::");
`})
	if len(r.Transports) != 1 {
		t.Fatal(r)
	}
	tr := r.Transports[0]
	if tr.AuthDetected || !tr.DNSRebindingProtected || !tr.WildcardCORS {
		t.Fatalf("%+v", tr)
	}
}

func TestTransportFrameworkMiddleware(t *testing.T) {
	const sdk = `import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
`
	for _, tc := range []struct {
		name, src, host string
		auth, dns, cors bool
	}{
		{"Fastify", `import fastify from "fastify";
import cors from "@fastify/cors";
const app=fastify();
app.register(cors,{origin:"*"});
app.addHook("preHandler",async (request, reply)=>{
 const key=request.headers["x-api-key"];
 if (key !== expected) throw Error();
});
app.post("/mcp",(req,res)=>new Http({allowedHosts:["localhost"]}).handleRequest(req,res));
app.listen({port:3000,host:"::"});
`, "::", true, true, true},
		{"Hono", `import {Hono} from "hono";
import {serve} from "@hono/node-server";
const api=new Hono();
api.use("*",(c,next)=>{if (c.req.header("Authorization")!==expected) return c.text("",401); return next()});
api.post("/mcp",c=>new Http({allowedOrigins:["http://localhost"]}).handleRequest(c.req.raw));
serve({fetch:api.fetch,hostname:"0.0.0.0",port:3000});
`, "0.0.0.0", true, true, false},
		{"Node", `import {createServer} from "node:http";
createServer((req,res)=>{
 const origin=req.headers.origin;
 if (!permitted.has(origin)) {res.end();return}
 res.writeHead(200,{"Access-Control-Allow-Origin":"*"});
 new Http({}).handleRequest(req,res);
}).listen(3000,"127.0.0.1");
`, "127.0.0.1", false, true, true},
		{"Unprotected", `import express from "express";
const api=express();
api.post("/mcp",(req,res)=>{
 const unrelated=new Map();
 if (unrelated.get("Authorization")) console.log("configured");
 console.log(req.headers.authorization);
 if (req.headers.origin != null) console.log("has origin");
 return new Http({enableDnsRebindingProtection:false, allowedHosts:["localhost"]});
});
api.use((req,res,next)=>{if (req.headers.authorization !== expected) return res.sendStatus(401);next()});
api.listen(3000,"localhost");
`, "localhost", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.js": sdk + tc.src})
			if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
				t.Fatal(r)
			}
			tr := r.Transports[0]
			if tr.BindHost == nil || *tr.BindHost != tc.host || tr.AuthDetected != tc.auth || tr.DNSRebindingProtected != tc.dns || tr.WildcardCORS != tc.cors {
				t.Fatalf("%+v", tr)
			}
		})
	}
}

func TestTransportWildcardCORSRequiresExplicitRestrictions(t *testing.T) {
	const sdk = `import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) return res.sendStatus(401);
  next();
});
app.use(cors({ origin: "*" }));
`
	for _, tc := range []struct {
		name        string
		options     string
		wantFinding bool
	}{
		{"flag only keeps wildcard CORS finding", "{enableDnsRebindingProtection: true}", true},
		{"explicit allowedHosts suppresses wildcard CORS", `{enableDnsRebindingProtection: true, allowedHosts: ["localhost"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": sdk + `app.post("/mcp", (req, res) => new Http(` + tc.options + `).handleRequest(req, res));
app.listen(3000, "0.0.0.0");
`})
			clean(t, r)
			if len(r.Transports) != 1 {
				t.Fatalf("%+v", r.Transports)
			}
			tr := r.Transports[0]
			if !tr.AuthDetected || !tr.DNSRebindingProtected || !tr.WildcardCORS {
				t.Fatalf("%+v", tr)
			}
			hits := rules.EvaluateTransports(r.Transports, false)
			found := false
			for _, f := range hits {
				if f.ID == "TRANSPORT-WILDCARD-CORS" {
					found = true
				}
			}
			if found != tc.wantFinding {
				t.Fatalf("wildcard CORS finding = %v, want %v (hits=%+v)", found, tc.wantFinding, hits)
			}
		})
	}
}

func TestTransportCommentsConstantsAndImportedAuth(t *testing.T) {
	t.Run("inline comments and 3-arg writeHead", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": `
import express from "express";
import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.post("/mcp", (req, res) => {
  res.writeHead(200, "OK", { "Access-Control-Allow-Origin": "*" });
  return new Http({ allowedHosts: [/* TODO */] }).handleRequest(req, res);
});
app.listen(3000, /* wildcard */ "0.0.0.0");
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || tr.DNSRebindingProtected || !tr.WildcardCORS {
			t.Fatalf("%+v", tr)
		}
	})

	t.Run("const transport options and mutated invalidation", func(t *testing.T) {
		r := scan(t, map[string]string{"server.ts": `
import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const HOST = "0.0.0.0";
const CORS_OPTS = { origin: "*" };
const SAFE_OPTS = { enableDnsRebindingProtection: true };
const MUT_OPTS = { enableDnsRebindingProtection: true };
MUT_OPTS.enableDnsRebindingProtection = false;
const app = express();
app.use(cors(CORS_OPTS));
app.post("/safe", (req, res) => new Http(SAFE_OPTS).handleRequest(req, res));
app.post("/mut", (req, res) => new Http(MUT_OPTS).handleRequest(req, res));
app.listen(3000, HOST);
`})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		safe, mut := r.Transports[0], r.Transports[1]
		if safe.BindHost == nil || *safe.BindHost != "0.0.0.0" || !safe.DNSRebindingProtected || !safe.WildcardCORS {
			t.Fatalf("safe = %+v", safe)
		}
		if mut.BindHost == nil || *mut.BindHost != "0.0.0.0" || mut.DNSRebindingProtected || !mut.WildcardCORS {
			t.Fatalf("mut = %+v", mut)
		}
	})

	t.Run("FastMCP imported authenticate", func(t *testing.T) {
		r := scan(t, map[string]string{
			"auth.ts": `export function checkAuth(req: any) { return true; }`,
			"server.ts": `
import { FastMCP } from "fastmcp";
import { checkAuth } from "./auth.js";
const server = new FastMCP({ authenticate: checkAuth });
server.start({ transportType: "httpStream", httpStream: { host: "0.0.0.0" } });
`,
		})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || !tr.AuthDetected {
			t.Fatalf("%+v", tr)
		}
		if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 0 {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})
}

func TestTSCrossFileTransportEnvCORSAndOAuth(t *testing.T) {
	t.Run("three-file router -> app -> index with imported auth, reflected credentials CORS, and env_default host", func(t *testing.T) {
		r := scan(t, map[string]string{
			"auth.ts": `
export function requireAuth(req: any, res: any, next: any) {
  if (!req.headers.authorization) {
    return res.sendStatus(401);
  }
  next();
}
`,
			"routes.ts": `
import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

export const mcpRouter = express.Router();
mcpRouter.post("/", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true });
  return transport.handleRequest(req, res);
});
`,
			"app.ts": `
import express from "express";
import cors from "cors";
import { requireAuth } from "./auth.js";
import { mcpRouter } from "./routes.js";

export const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(requireAuth);
app.use("/mcp", mcpRouter);
`,
			"index.ts": `
import { app } from "./app.js";

const HOST = process.env.HOST || "0.0.0.0";
app.listen(3000, HOST);
`,
		})
		clean(t, r)
		if len(r.Transports) != 1 {
			t.Fatalf("got %d transports: %+v", len(r.Transports), r.Transports)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || tr.BindHostSource != "env_default" ||
			!tr.AuthDetected || !tr.DNSRebindingProtected || !tr.ReflectedCORS || !tr.CredentialsCORS {
			t.Fatalf("unexpected linked transport: %+v", tr)
		}
		hits := rules.EvaluateTransports(r.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-CORS-CREDENTIALS" {
			t.Fatalf("got %+v, want single TRANSPORT-CORS-CREDENTIALS", hits)
		}
	})

	t.Run("cross-file omitted express listen host resolves to :: while fastify stays default", func(t *testing.T) {
		r := scan(t, map[string]string{
			"apps.ts": `
import express from "express";
import fastify from "fastify";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";

export const expApp = express();
expApp.get("/sse", (req, res) => new SSEServerTransport("/messages", res));

export const fastApp = fastify();
fastApp.get("/sse", (req, res) => new SSEServerTransport("/messages", res));
`,
			"main.ts": `
import { expApp, fastApp } from "./apps.js";
expApp.listen(3000);
fastApp.listen({ port: 3001 });
`,
		})
		clean(t, r)
		if len(r.Transports) != 2 {
			t.Fatalf("got %+v", r.Transports)
		}
		expTr, fastTr := r.Transports[0], r.Transports[1]
		if expTr.BindHost == nil || *expTr.BindHost != "::" {
			t.Fatalf("expected express :: bind, got %+v", expTr)
		}
		if fastTr.BindHost != nil || fastTr.BindHostUnresolved {
			t.Fatalf("expected fastify default bind, got %+v", fastTr)
		}
	})

	t.Run("bare cors(), reflected header + credentials, and non-literal env fallback stays unresolved", func(t *testing.T) {
		r := scan(t, map[string]string{
			"server.ts": `
import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport as Http } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const a = express();
a.use(cors());
a.post("/mcp", (req, res) => new Http({}).handleRequest(req, res));
a.listen(3000, process.env.HOST ?? getHost());

const b = express();
b.post("/mcp", (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  return new Http({}).handleRequest(req, res);
});
b.listen(3001, process.env.HOST ?? "127.0.0.1");
`,
		})
		clean(t, r)
		if len(r.Transports) != 2 {
			t.Fatalf("got %+v", r.Transports)
		}
		ta, tb := r.Transports[0], r.Transports[1]
		if !ta.BindHostUnresolved || ta.BindHost != nil || !ta.WildcardCORS || ta.CredentialsCORS {
			t.Fatalf("ta unexpected: %+v", ta)
		}
		if tb.BindHost == nil || *tb.BindHost != "127.0.0.1" || tb.BindHostSource != "env_default" ||
			!tb.ReflectedCORS || !tb.CredentialsCORS {
			t.Fatalf("tb unexpected: %+v", tb)
		}
	})

	t.Run("static OAuth config extraction and RFC 8252 loopback exemption", func(t *testing.T) {
		r := scan(t, map[string]string{
			"oauth.ts": `
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const router = mcpAuthRouter({
  issuerUrl: new URL("http://auth.example.com"),
  resourceServerUrl: new URL("http://127.0.0.1:8080/mcp"),
  serviceDocumentationUrl: new URL("http://[::1]:8080/docs"),
  redirectUris: ["*", "https://safe.example.com/cb"],
});

export const metadata = {
  issuer: "http://idp.example.org",
  authorization_endpoint: "https://idp.example.org/authorize",
  token_endpoint: "http://localhost:9000/token",
  code_challenge_methods_supported: ["plain", "S256"],
  requirePkce: false,
};
`,
		})
		clean(t, r)
		if !r.OAuthScopeDetected {
			t.Fatalf("expected OAuthScopeDetected=true")
		}
		findings := rules.EvaluateOAuth(r.Transports, r.OAuthScopeDetected, r.OAuthConfigIssues, nil, false)
		counts := make(map[string]int)
		for _, f := range findings {
			counts[f.ID]++
		}
		// 2 non-loopback http:// URLs + 2 weak PKCE (plain, requirePkce: false) = 4 INSECURE-CONFIG; 1 wildcard redirectUris = 1 OPEN-REDIRECT.
		if counts["TRANSPORT-OAUTH-INSECURE-CONFIG"] != 4 || counts["TRANSPORT-OAUTH-OPEN-REDIRECT"] != 1 {
			t.Fatalf("unexpected OAuth findings counts=%v findings=%+v", counts, findings)
		}
	})
}
