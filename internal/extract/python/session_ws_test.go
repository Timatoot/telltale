package python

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

func TestPySessionIDGeneratorEntropy(t *testing.T) {
	const imports = `from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
import random
import uuid
import time
import secrets
import os
`
	for _, tc := range []struct {
		name string
		src  string
		weak bool
	}{
		{
			name: "random_randint",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: str(random.randint(0, 100000)))` + "\n",
			weak: true,
		},
		{
			name: "random_random",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: str(random.random()))` + "\n",
			weak: true,
		},
		{
			name: "random_choice",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: random.choice("abcdef"))` + "\n",
			weak: true,
		},
		{
			name: "random_randrange",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: str(random.randrange(1000)))` + "\n",
			weak: true,
		},
		{
			name: "uuid_uuid1",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: uuid.uuid1().hex)` + "\n",
			weak: true,
		},
		{
			name: "time_time",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: str(time.time()))` + "\n",
			weak: true,
		},
		{
			name: "helper_function",
			src:  "def make_sid():\n    return str(random.randint(0, 100000))\nmanager = StreamableHTTPSessionManager(app=app, session_id_generator=make_sid)\n",
			weak: true,
		},
		{
			name: "helper_depth_two",
			src:  "def inner_sid():\n    return uuid.uuid1().hex\ndef make_sid():\n    return inner_sid()\nmanager = StreamableHTTPSessionManager(app=app, session_id_generator=make_sid)\n",
			weak: true,
		},
		{
			name: "counter_increment",
			src:  "counter = 0\ndef make_sid():\n    global counter\n    counter += 1\n    return str(counter)\nmanager = StreamableHTTPSessionManager(app=app, session_id_generator=make_sid)\n",
			weak: true,
		},
		{
			name: "attribute_assignment",
			src:  "manager = StreamableHTTPSessionManager(app=app)\nmanager.session_id_generator = lambda: uuid.uuid1().hex\n",
			weak: true,
		},
		{
			name: "secrets_token_urlsafe",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: secrets.token_urlsafe(32))` + "\n",
			weak: false,
		},
		{
			name: "secrets_token_hex",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: secrets.token_hex(16))` + "\n",
			weak: false,
		},
		{
			name: "uuid_uuid4",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: str(uuid.uuid4()))` + "\n",
			weak: false,
		},
		{
			name: "os_urandom",
			src:  `manager = StreamableHTTPSessionManager(app=app, session_id_generator=lambda: os.urandom(16).hex())` + "\n",
			weak: false,
		},
		{
			name: "helper_allowlisted",
			src:  "def make_sid():\n    return secrets.token_urlsafe(32)\nmanager = StreamableHTTPSessionManager(app=app, session_id_generator=make_sid)\n",
			weak: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": imports + tc.src})
			if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
				t.Fatalf("extraction errors: %+v", r)
			}
			if len(r.Transports) != 1 || r.Transports[0].Kind != "streamable_http" || r.Transports[0].WeakSessionIDGenerator != tc.weak {
				t.Fatalf("transports = %+v, want weak=%v", r.Transports, tc.weak)
			}
			findings := rules.EvaluateTransports(r.Transports, false)
			if got := hasFinding(findings, "TRANSPORT-SESSION-ID-WEAK"); got != tc.weak {
				t.Fatalf("weak finding = %v, want %v (findings=%+v)", got, tc.weak, findings)
			}
		})
	}
}

func TestPyWebSocketOriginValidationExtraction(t *testing.T) {
	const header = `import uvicorn
from fastapi import FastAPI, WebSocket
from mcp.server.websocket import websocket_server
from mcp.server.lowlevel import Server

app = FastAPI()
server = Server("demo")

`
	for _, tc := range []struct {
		name           string
		src            string
		wantTransports int
		wantProtected  bool
		wantFinding    bool
		wantHost       string
	}{
		{
			name: "loopback_missing_origin",
			src: header + `@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="127.0.0.1")
`,
			wantTransports: 1, wantFinding: true, wantHost: "127.0.0.1",
		},
		{
			name: "wildcard_missing_origin",
			src: header + `@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="0.0.0.0")
`,
			wantTransports: 1, wantFinding: true, wantHost: "0.0.0.0",
		},
		{
			name: "origin_check_before_accept",
			src: header + `ALLOWED = {"http://localhost:3000"}

@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    if origin not in ALLOWED:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="127.0.0.1")
`,
			wantTransports: 1, wantProtected: true, wantHost: "127.0.0.1",
		},
		{
			name: "host_check_direct",
			src: header + `@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    if websocket.headers.get("host") != "localhost:8000":
        await websocket.close()
        return
    await websocket.accept()
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="0.0.0.0")
`,
			wantTransports: 1, wantProtected: true, wantHost: "0.0.0.0",
		},
		{
			name: "origin_check_after_accept_is_not_validation",
			src: header + `@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    await websocket.accept()
    if websocket.headers.get("origin") not in {"http://localhost:3000"}:
        await websocket.close()
        return
    async with websocket_server(websocket.scope, websocket.receive, websocket.send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="127.0.0.1")
`,
			wantTransports: 1, wantFinding: true, wantHost: "127.0.0.1",
		},
		{
			name: "server_run_route_only",
			src: `import uvicorn
from fastapi import FastAPI, WebSocket
from mcp.server.lowlevel import Server
app = FastAPI()
server = Server("demo")
@app.websocket("/ws")
async def endpoint(websocket: WebSocket):
    if websocket.headers["origin"] not in {"http://localhost:3000"}:
        await websocket.close()
        return
    await websocket.accept()
    await server.run(websocket.receive_text, websocket.send_text, server.create_initialization_options())
uvicorn.run(app, host="0.0.0.0")
`,
			wantTransports: 1, wantProtected: true, wantHost: "0.0.0.0",
		},
		{
			name: "non_mcp_generic_websocket_route_excluded",
			src: `from fastapi import FastAPI, WebSocket
app = FastAPI()
@app.websocket("/ws")
async def echo(websocket: WebSocket):
    await websocket.accept()
    while True:
        msg = await websocket.receive_text()
        await websocket.send_text(msg)
`,
			wantTransports: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": tc.src})
			if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
				t.Fatalf("extraction errors: %+v", r)
			}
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
			if tc.wantHost != "" && (tr.BindHost == nil || *tr.BindHost != tc.wantHost) {
				t.Fatalf("bind host = %v, want %q", tr.BindHost, tc.wantHost)
			}
			findings := rules.EvaluateTransports(r.Transports, false)
			if got := hasFinding(findings, "TRANSPORT-WS-MISSING-ORIGIN"); got != tc.wantFinding {
				t.Fatalf("WS finding = %v, want %v (findings=%+v)", got, tc.wantFinding, findings)
			}
		})
	}
}
