package python

import (
	"os"
	"testing"

	"github.com/Timatoot/telltale/internal/rules"
)

func TestTransportFixtures(t *testing.T) {
	for _, tc := range []struct {
		fixture, host   string
		auth, dns, cors bool
		findings        int
	}{
		{"v3_transport_benign", "::", true, true, false, 0},
		{"v3_transport_vuln", "0.0.0.0", false, false, true, 2},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			src, err := os.ReadFile("../../../testdata/fixtures/" + tc.fixture + "/server.py")
			if err != nil {
				t.Fatal(err)
			}
			r := extract(t, map[string]string{"server.py": string(src)})
			if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
				t.Fatal(r)
			}
			tr := r.Transports[0]
			if tr.TransportID != "transport:py:server.py:sse#1" || tr.BindHost == nil || *tr.BindHost != tc.host || tr.AuthDetected != tc.auth || tr.DNSRebindingProtected != tc.dns || tr.WildcardCORS != tc.cors {
				t.Fatalf("%+v", tr)
			}
			if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != tc.findings {
				t.Fatal(hits)
			}
		})
	}
}

func TestPythonTransportDeclarations(t *testing.T) {
	r := extract(t, map[string]string{"m.py": server + `
from mcp.server.stdio import stdio_server as pipes
from mcp.server.transport_security import TransportSecuritySettings as Security
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
other = FastMCP("network",host="::",transport_security=Security(enable_dns_rebinding_protection=True))
app.run()
pipes()
app.run(transport="sse")
other.run(transport="streamable-http",host="localhost")
other.run(transport="sse",host=get_host())
StreamableHTTPSessionManager(app=app)
fake.run(transport="sse")
app.run(transport=choose())
`})
	want := []string{"stdio", "stdio", "sse", "streamable_http", "sse", "streamable_http"}
	if len(r.Transports) != len(want) || len(r.ParseErrors) != 0 {
		t.Fatal(r)
	}
	for i, tr := range r.Transports {
		if tr.Kind != want[i] {
			t.Fatal(tr)
		}
	}
	tr := r.Transports[3]
	if tr.BindHost == nil || *tr.BindHost != "localhost" || !tr.DNSRebindingProtected || r.Transports[2].DNSRebindingProtected || !r.Transports[4].BindHostUnresolved {
		t.Fatal(r.Transports)
	}
	if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 2 {
		t.Fatal(hits)
	}
}

func TestPythonTransportMiddlewareScope(t *testing.T) {
	r := extract(t, map[string]string{"m.py": server + `
import uvicorn
from starlette.middleware.cors import CORSMiddleware
api = app.streamable_http_app()
@api.middleware("http")
async def validate(request, call_next):
    if request.headers.get("Origin") not in permitted:
        raise ValueError()
    if not request.headers["Authorization"].startswith("Bearer "):
        raise ValueError()
    return await call_next(request)
other = FastMCP("other")
unrelated = other.sse_app()
unrelated.add_middleware(CORSMiddleware, allow_origins=["*"])
uvicorn.run(api, host="127.0.0.1")
`})
	if len(r.Transports) != 2 {
		t.Fatal(r)
	}
	a, b := r.Transports[0], r.Transports[1]
	if !a.DNSRebindingProtected || !a.AuthDetected || a.WildcardCORS || b.AuthDetected || !b.WildcardCORS {
		t.Fatalf("%+v", r.Transports)
	}
}

func TestTransportDependenciesAndHostGuards(t *testing.T) {
	r := extract(t, map[string]string{"server.py": server + `
from fastapi import FastAPI, Depends
from fastapi.security import APIKeyHeader
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.cors import CORSMiddleware
import uvicorn
key = APIKeyHeader(name="x-api-key")
front = FastAPI(dependencies=[Depends(key)], middleware=[
    Middleware(TrustedHostMiddleware, allowed_hosts=["*"]),
    Middleware(CORSMiddleware, allow_origins=["http://localhost"]),
])
api = app.sse_app()
front.mount("/mcp", api)
@front.middleware("http")
async def check(request, call_next):
    origin = request.headers.get("Origin")
    if origin is not None:
        print(origin)
    return await call_next(request)
uvicorn.run(front, host="::")
`})
	if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
		t.Fatal(r)
	}
	tr := r.Transports[0]
	if tr.BindHost == nil || *tr.BindHost != "::" || !tr.AuthDetected || tr.DNSRebindingProtected || tr.WildcardCORS {
		t.Fatalf("%+v", tr)
	}
}

func TestPythonTransportEdgeCases(t *testing.T) {
	t.Run("annotated depends and tuple trusted hosts", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": server + `
from typing import Annotated
from fastapi import Depends, FastAPI
from fastapi.security import HTTPBearer
from mcp.server.sse import SseServerTransport
from starlette.middleware.trustedhost import TrustedHostMiddleware
import uvicorn

app = FastAPI()
bearer = HTTPBearer()
sse = SseServerTransport("/messages")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=("localhost", "127.0.0.1"))

@app.get("/sse")
async def events(request, creds: Annotated[str, Depends(bearer)]):
    async with sse.connect_sse(request.scope, request.receive, request._send):
        pass

uvicorn.run(app, host="0.0.0.0")
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if !tr.AuthDetected || !tr.DNSRebindingProtected || tr.WildcardCORS {
			t.Fatalf("%+v", tr)
		}
		if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 0 {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})

	t.Run("comment-only allowed_hosts does not bypass DNS check", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": server + `
from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware
import uvicorn

front = FastAPI()
front.add_middleware(TrustedHostMiddleware, allowed_hosts=[
    # TODO: add hosts
])
api = app.sse_app()
front.mount("/mcp", # subapp
    api)
uvicorn.run(front, host="127.0.0.1")
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "127.0.0.1" || tr.DNSRebindingProtected {
			t.Fatalf("%+v", tr)
		}
	})

	t.Run("TransportSecuritySettings allowed_hosts and explicit disable", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": server + `
from mcp.server.transport_security import TransportSecuritySettings as Sec
ok_srv = FastMCP("ok", transport_security=Sec(allowed_hosts=["127.0.0.1:*"]))
off_srv = FastMCP("off", transport_security=Sec(enable_dns_rebinding_protection=False, allowed_hosts=["127.0.0.1:*"]))
ok_srv.run(transport="sse")
off_srv.run(transport="sse")
`})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		if !r.Transports[0].DNSRebindingProtected || r.Transports[1].DNSRebindingProtected {
			t.Fatalf("%+v", r.Transports)
		}
	})
}
