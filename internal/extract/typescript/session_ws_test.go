package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func hasFinding(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestSessionIDGeneratorEntropy(t *testing.T) {
	const imports = `import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import * as uuid from "uuid";
import { v4 as uuidv4 } from "uuid";
import { randomBytes } from "node:crypto";
import { nanoid } from "nanoid";
import { ulid } from "ulid";
`
	for _, tc := range []struct {
		name string
		pre  string
		expr string
		weak bool
	}{
		{name: "math_random", expr: `() => Math.random().toString(36).slice(2)`, weak: true},
		{name: "date_now", expr: `() => Date.now().toString(36)`, weak: true},
		{name: "date_gettime", expr: `() => new Date().getTime().toString(36)`, weak: true},
		{name: "uuid_v1", expr: `() => uuid.v1()`, weak: true},
		{name: "helper_reference", pre: `function makeId() { return Math.random().toString(36); }`, expr: `makeId`, weak: true},
		{name: "helper_depth_two", pre: `function innerId() { return Date.now() + ""; } function makeId() { return innerId(); }`, expr: `makeId`, weak: true},
		{name: "counter_update", pre: `let seq = 0; function nextId() { return String(++seq); }`, expr: `nextId`, weak: true},
		{name: "counter_augmented", pre: `let seq = 0;`, expr: `() => String(seq += 1)`, weak: true},
		{name: "crypto_random_uuid", expr: `() => crypto.randomUUID()`, weak: false},
		{name: "random_bytes", expr: `() => randomBytes(16).toString("hex")`, weak: false},
		{name: "uuid_v4", expr: `() => uuidv4()`, weak: false},
		{name: "nanoid", expr: `() => nanoid()`, weak: false},
		{name: "ulid", expr: `() => ulid()`, weak: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := imports + tc.pre + "\nconst transport = new StreamableHTTPServerTransport({ sessionIdGenerator: " + tc.expr + " });\n"
			r := scan(t, map[string]string{"server.ts": src})
			clean(t, r)
			if len(r.Transports) != 1 {
				t.Fatalf("transports = %+v, want 1", r.Transports)
			}
			if r.Transports[0].Kind != "streamable_http" || r.Transports[0].WeakSessionIDGenerator != tc.weak {
				t.Fatalf("transport = %+v, weak=%v", r.Transports[0], tc.weak)
			}
			findings := rules.EvaluateTransports(r.Transports, false)
			if got := hasFinding(findings, "TRANSPORT-SESSION-ID-WEAK"); got != tc.weak {
				t.Fatalf("weak finding = %v, want %v (findings=%+v)", got, tc.weak, findings)
			}
		})
	}
}

func TestWebSocketOriginValidationExtraction(t *testing.T) {
	const header = `import { WebSocketServer } from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
const server = new Server({ name: "demo", version: "1" }, { capabilities: {} });
`
	for _, tc := range []struct {
		name           string
		src            string
		wantTransports int
		wantProtected  bool
		wantFinding    bool
	}{
		{
			name: "loopback_missing_origin",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantFinding: true,
		},
		{
			name: "wildcard_missing_origin",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "0.0.0.0" });
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantFinding: true,
		},
		{
			name: "connection_origin_check",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {
  if (!allowedOrigins.includes(req.headers.origin)) return;
  server.connect(createTransport(ws));
});
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "connection_host_check",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {
  if (req.headers["host"] !== expectedHost) return;
  server.connect(createTransport(ws));
});
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "verify_client_origin_check",
			src: header + `const wss = new WebSocketServer({
  port: 8765,
  host: "0.0.0.0",
  verifyClient: (info, cb) => {
    if (!allowedOrigins.includes(info.req.headers.origin)) return cb(false);
    cb(true);
  },
});
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "upgrade_handle_upgrade_check",
			src: header + `import http from "node:http";
const wss = new WebSocketServer({ noServer: true });
const httpServer = http.createServer();
httpServer.on("upgrade", (req, socket, head) => {
  if (req.headers.origin !== allowedOrigin) return socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => { server.connect(createTransport(ws)); });
});
httpServer.listen(8765, "127.0.0.1");
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "server_connect_binding_without_sdk_import",
			src: `import { WebSocketServer } from "ws";
const server = makeMcpServer();
const wss = new WebSocketServer({ port: 9000, host: "127.0.0.1" });
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantFinding: true,
		},
		{
			name: "non_mcp_hmr_noise_excluded",
			src: `import { WebSocketServer } from "ws";
const wss = new WebSocketServer({ port: 24678 });
wss.on("connection", (ws) => { ws.send("reload"); });
`,
			wantTransports: 0,
		},
		{
			name: "connection_mere_header_logging_unprotected",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {
  console.log(req.headers.origin, req.headers["host"]);
  server.connect(createTransport(ws));
});
`,
			wantTransports: 1, wantProtected: false, wantFinding: true,
		},
		{
			name: "connection_origin_named_logger_unprotected",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {
  logOrigin(req);
  server.connect(createTransport(ws));
});
`,
			wantTransports: 1, wantProtected: false, wantFinding: true,
		},
		{
			name: "verify_client_param_name_without_check_unprotected",
			src: header + `const wss = new WebSocketServer({
  port: 8765,
  host: "127.0.0.1",
  verifyClient: ({ origin }) => {
    console.log(origin);
    return true;
  },
});
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantProtected: false, wantFinding: true,
		},
		{
			name: "verify_client_destructured_origin_validated",
			src: header + `const wss = new WebSocketServer({
  port: 8765,
  host: "127.0.0.1",
  verifyClient: ({ origin }) => allowedOrigins.includes(origin),
});
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "connection_local_var_origin_validated",
			src: header + `const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (ws, req) => {
  const { origin } = req.headers;
  if (!allowedOrigins.has(origin)) return;
  server.connect(createTransport(ws));
});
`,
			wantTransports: 1, wantProtected: true,
		},
		{
			name: "outbound_ws_default_client_excluded",
			src: `import WebSocket from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
const server = new Server({ name: "demo", version: "1" }, { capabilities: {} });
void server;
const ws = new WebSocket(
  "ws://127.0.0.1:9000/client?token=abc",
  { perMessageDeflate: false, maxPayload: 256 * 1024 * 1024 },
);
void ws;
`,
			wantTransports: 0,
		},
		{
			name: "outbound_ws_named_client_excluded",
			src: `import { WebSocket } from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
const server = new Server({ name: "demo", version: "1" }, { capabilities: {} });
void server;
const ws = new WebSocket("ws://127.0.0.1:9000/relay");
void ws;
`,
			wantTransports: 0,
		},
		{
			name: "ws_namespace_server_still_detected",
			src: `import * as ws from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
const server = new Server({ name: "demo", version: "1" }, { capabilities: {} });
const wss = new ws.Server({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (sock) => { server.connect(createTransport(sock)); });
`,
			wantTransports: 1, wantFinding: true,
		},
		{
			name: "client_sdk_only_local_ws_server_excluded",
			src: `import { WebSocketServer } from "ws";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
void Client;
const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });
wss.on("connection", (sock) => { sock.send("0.1.x"); });
`,
			wantTransports: 0,
		},
		{
			name: "fake_test_helper_ws_server_excluded",
			src: header + `import http from "node:http";
async function startFakeLegacyServer() {
  const httpServer = http.createServer((_req, res) => res.end("0.1.x"));
  const wss = new WebSocketServer({ server: httpServer });
  void wss;
}
void startFakeLegacyServer;
`,
			wantTransports: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": tc.src})
			clean(t, r)
			var ws []model.TransportFact
			for _, tr := range r.Transports {
				if tr.Kind == model.KindWebSocket {
					ws = append(ws, tr)
				}
			}
			if len(ws) != tc.wantTransports {
				t.Fatalf("websocket transports = %+v, want %d", r.Transports, tc.wantTransports)
			}
			if tc.wantTransports == 0 {
				if findings := rules.EvaluateTransports(r.Transports, false); len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				return
			}
			tr := ws[0]
			if tr.DNSRebindingProtected != tc.wantProtected {
				t.Fatalf("protected = %v, want %v (%+v)", tr.DNSRebindingProtected, tc.wantProtected, tr)
			}
			if tc.name == "loopback_missing_origin" && (tr.BindHost == nil || *tr.BindHost != "127.0.0.1") {
				t.Fatalf("bind host = %v", tr.BindHost)
			}
			if tc.name == "wildcard_missing_origin" && (tr.BindHost == nil || *tr.BindHost != "0.0.0.0") {
				t.Fatalf("bind host = %v", tr.BindHost)
			}
			findings := rules.EvaluateTransports(r.Transports, false)
			if got := hasFinding(findings, "TRANSPORT-WS-MISSING-ORIGIN"); got != tc.wantFinding {
				t.Fatalf("WS finding = %v, want %v (findings=%+v)", got, tc.wantFinding, findings)
			}
		})
	}

	t.Run("smoke_script_path_excluded", func(t *testing.T) {
		src := header + `import http from "node:http";
const httpServer = http.createServer((_req, res) => res.end("0.1.x"));
const wss = new WebSocketServer({ server: httpServer });
wss.on("connection", (ws) => { server.connect(createTransport(ws)); });
`
		r := scan(t, map[string]string{"apps/extension/scripts/smoke-browser-control.ts": src})
		clean(t, r)
		if len(r.Transports) != 0 {
			t.Fatalf("expected smoke script websocket transport to be excluded, got %+v", r.Transports)
		}
		if findings := rules.EvaluateTransports(r.Transports, false); len(findings) != 0 {
			t.Fatalf("unexpected findings: %+v", findings)
		}
	})
}
