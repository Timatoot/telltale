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

func TestTransportFixtures(t *testing.T) {
	for _, ext := range []string{"ts", "js"} {
		for _, tc := range []struct {
			fixture, host   string
			auth, dns, cors bool
			findings        int
		}{
			{"v3_transport_benign", "0.0.0.0", true, true, false, 0},
			{"v3_transport_vuln", "127.0.0.1", false, false, true, 2},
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
