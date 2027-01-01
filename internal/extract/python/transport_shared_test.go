package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func sharedFlags(r Result) (server, transport bool, count int) {
	for _, tr := range r.Transports {
		if tr.Kind != "sse" && tr.Kind != "streamable_http" {
			continue
		}
		count++
		if tr.SharedServerInstance {
			server = true
		}
		if tr.SharedTransportInstance {
			transport = true
		}
	}
	return server, transport, count
}

func TestSharedServerAndTransportDetection(t *testing.T) {
	cases := []struct {
		name              string
		src               string
		wantSharedServer  bool
		wantSharedServerT bool
		wantCount         int
	}{
		{
			name: "module_scoped_streamable_http_transport",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.streamable_http import StreamableHTTPServerTransport

app = FastAPI()
transport = StreamableHTTPServerTransport("/mcp")

@app.post("/mcp")
async def handle_mcp(request):
    await transport.handle_request(request.scope, request.receive, request._send)

uvicorn.run(app, host="127.0.0.1")
`,
			wantSharedServerT: true,
			wantCount:         1,
		},
		{
			name: "module_scoped_lowlevel_server_run_in_route",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.lowlevel import Server
from mcp.server.sse import SseServerTransport

app = FastAPI()
sse = SseServerTransport("/messages")
server = Server("demo")

@app.get("/sse")
async def events(request):
    async with sse.connect_sse(request.scope, request.receive, request._send) as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

uvicorn.run(app, host="127.0.0.1")
`,
			wantSharedServer: true,
			wantCount:        1,
		},
		{
			name: "handler_local_streamable_http_transport_is_exempt",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.streamable_http import StreamableHTTPServerTransport

app = FastAPI()

@app.post("/mcp")
async def handle_mcp(request):
    transport = StreamableHTTPServerTransport("/mcp")
    await transport.handle_request(request.scope, request.receive, request._send)

uvicorn.run(app, host="127.0.0.1")
`,
			wantCount: 1,
		},
		{
			name: "handler_factory_return_is_exempt",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.streamable_http import StreamableHTTPServerTransport

def make_transport():
    return StreamableHTTPServerTransport("/mcp")

app = FastAPI()

@app.post("/mcp")
async def handle_mcp(request):
    transport = make_transport()
    await transport.handle_request(request.scope, request.receive, request._send)

uvicorn.run(app, host="127.0.0.1")
`,
			wantCount: 1,
		},
		{
			name: "dict_keyed_session_lookup_is_exempt",
			src: `import uvicorn
from fastapi import FastAPI

app = FastAPI()
transports = {}
sessions = {}

@app.post("/mcp")
async def handle_mcp(request):
    transport = transports.get(request.headers.get("mcp-session-id"))
    await transport.handle_request(request.scope, request.receive, request._send)

@app.post("/sse")
async def handle_sse(request):
    await sessions[request.headers.get("mcp-session-id")].handle_request(request.scope, request.receive, request._send)

uvicorn.run(app, host="127.0.0.1")
`,
			wantCount: 0,
		},
		{
			name: "forward_declared_module_transport",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.streamable_http import StreamableHTTPServerTransport

app = FastAPI()

@app.post("/mcp")
async def handle_mcp(request):
    await transport.handle_request(request.scope, request.receive, request._send)

transport = StreamableHTTPServerTransport("/mcp")
uvicorn.run(app, host="127.0.0.1")
`,
			wantSharedServerT: true,
			wantCount:         1,
		},
		{
			name: "raw_asgi_route_handler_with_starlette_route",
			src: `from starlette.applications import Starlette
from starlette.routing import Route
from mcp.server.streamable_http import StreamableHTTPServerTransport

transport = StreamableHTTPServerTransport("/mcp")

async def handle_mcp(scope, receive, send):
    await transport.handle_request(scope, receive, send)

app = Starlette(routes=[Route("/mcp", endpoint=handle_mcp)])
`,
			wantSharedServerT: true,
			wantCount:         1,
		},
		{
			name: "fastmcp_streamable_http_app_is_exempt",
			src: `import uvicorn
from fastapi import FastAPI
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")
app = FastAPI()
app.mount("/mcp", mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`,
			wantCount: 1,
		},
		{
			name: "stdio_server_is_exempt",
			src: `from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

server = Server("demo")

async def main():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
`,
			wantCount: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": tc.src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			server, transport, count := sharedFlags(r)
			if count != tc.wantCount || server != tc.wantSharedServer || transport != tc.wantSharedServerT {
				t.Fatalf("shared flags = (%v, %v), count=%d want (%v, %v), count=%d transports=%+v",
					server, transport, count, tc.wantSharedServer, tc.wantSharedServerT, tc.wantCount, r.Transports)
			}
			hits := rules.EvaluateTransports(r.Transports, false)
			var shared []model.Finding
			for _, f := range hits {
				if f.ID == "TRANSPORT-SHARED-SERVER-INSTANCE" {
					shared = append(shared, f)
				}
			}
			wantShared := tc.wantSharedServer || tc.wantSharedServerT
			if wantShared != (len(shared) == 1) {
				t.Fatalf("shared findings = %+v, want present=%v", shared, wantShared)
			}
		})
	}
}

func TestSharedServerPythonCrossFileImportedSingleton(t *testing.T) {
	t.Run("imported streamable transport", func(t *testing.T) {
		r := extract(t, map[string]string{
			"transport.py": `from mcp.server.streamable_http import StreamableHTTPServerTransport
transport = StreamableHTTPServerTransport("/mcp")
`,
			"routes.py": `from fastapi import FastAPI
from transport import transport

app = FastAPI()

@app.post("/mcp")
async def handle_mcp(request):
    await transport.handle_request(request.scope, request.receive, request._send)
`,
		})
		if len(r.ParseErrors) != 0 {
			t.Fatalf("parse errors: %+v", r.ParseErrors)
		}
		var http []model.TransportFact
		for _, tr := range r.Transports {
			if tr.Kind == "streamable_http" {
				http = append(http, tr)
			}
		}
		if len(http) != 1 || !http[0].SharedTransportInstance {
			t.Fatalf("unexpected transports: %+v", r.Transports)
		}
		if http[0].TransportID != "transport:py:transport.py:streamable_http#1" {
			t.Fatalf("transport id = %q", http[0].TransportID)
		}
	})
}
