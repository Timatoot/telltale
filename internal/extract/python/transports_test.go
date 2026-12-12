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
	if !r.Transports[5].BindHostUnresolved {
		t.Fatal("unmounted session manager must have an unresolved host")
	}
	if hits := rules.EvaluateTransports(r.Transports, false); len(hits) != 5 {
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

func TestPythonV7CrossFileTransportEnvCORSAndOAuth(t *testing.T) {
	t.Run("three-file router -> app -> main with env_default host and credentials CORS", func(t *testing.T) {
		r := extract(t, map[string]string{
			"auth.py": `
from fastapi.security import HTTPBearer
bearer = HTTPBearer()
`,
			"routes.py": `
from fastapi import APIRouter
from mcp.server.sse import SseServerTransport

mcp_router = APIRouter()
sse = SseServerTransport("/messages")

@mcp_router.get("/sse")
async def events(request):
    async with sse.connect_sse(request.scope, request.receive, request._send):
        pass
`,
			"app.py": `
from fastapi import Depends, FastAPI
from starlette.middleware.cors import CORSMiddleware
from auth import bearer
from routes import mcp_router

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)
app.include_router(mcp_router, dependencies=[Depends(bearer)])
`,
			"main.py": `
import os
import uvicorn
from app import app

uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"))
`,
		})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || tr.BindHostSource != "env_default" ||
			!tr.AuthDetected || !tr.ReflectedCORS || !tr.CredentialsCORS {
			t.Fatalf("unexpected linked transport: %+v", tr)
		}
		hits := rules.EvaluateTransports(r.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-CORS-CREDENTIALS" {
			t.Fatalf("got findings %+v, want single TRANSPORT-CORS-CREDENTIALS", hits)
		}
	})

	t.Run("uvicorn string target and distinct app isolation", func(t *testing.T) {
		r := extract(t, map[string]string{
			"server.py": `
from fastapi import FastAPI
from fastapi.security import HTTPBearer
from fastapi import Depends
from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware

m1 = FastMCP("one")
m2 = FastMCP("two")
bearer = HTTPBearer()
app1 = FastAPI(dependencies=[Depends(bearer)])
app1.mount("/mcp", m1.sse_app())
app2 = FastAPI()
app2.add_middleware(CORSMiddleware, allow_origins=["*"])
app2.mount("/mcp", m2.streamable_http_app())
`,
			"run.py": `
import os
import uvicorn
HOST = os.environ.get("HOST") or "0.0.0.0"
uvicorn.run("server:app1", host=HOST)
uvicorn.run("server:app2", host=os.getenv("OTHER_HOST", get_dynamic()))
`,
		})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		tr1, tr2 := r.Transports[0], r.Transports[1]
		if tr1.BindHost == nil || *tr1.BindHost != "0.0.0.0" || tr1.BindHostSource != "env_default" || !tr1.AuthDetected || tr1.WildcardCORS {
			t.Fatalf("app1 contaminated: %+v", tr1)
		}
		if !tr2.BindHostUnresolved || tr2.BindHost != nil || tr2.AuthDetected || !tr2.WildcardCORS {
			t.Fatalf("app2 unexpected: %+v", tr2)
		}
	})

	t.Run("manual reflected origin and credentials headers", func(t *testing.T) {
		r := extract(t, map[string]string{
			"server.py": `
import uvicorn
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("refl")
api = mcp.streamable_http_app()

@api.middleware("http")
async def add_cors(request, call_next):
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

uvicorn.run(api, host="127.0.0.1")
`,
		})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		tr := r.Transports[0]
		if !tr.ReflectedCORS || !tr.CredentialsCORS {
			t.Fatalf("expected reflected+credentials CORS: %+v", tr)
		}
	})

	t.Run("static OAuth config and RFC 8252 loopback exemption", func(t *testing.T) {
		r := extract(t, map[string]string{
			"oauth.py": `
from mcp.server.auth.settings import AuthSettings

bad_settings = AuthSettings(
    issuer_url="http://auth.example.com",
    resource_server_url="http://localhost.evil.com/mcp",
    service_documentation_url="http://127.0.0.1:8080/docs",
)
local_ok = AuthSettings(
    issuer_url="http://localhost:9000",
    resource_server_url="http://[::1]:9001/mcp",
)
meta = {
    "issuer": "http://idp.example.org",
    "authorization_endpoint": "https://idp.example.org/authorize",
    "code_challenge_methods_supported": ["plain", "S256"],
    "redirect_uris": ["*"],
}
disabled = {
    "code_challenge_methods_supported": [],
    "require_pkce": False,
}
`,
		})
		if !r.OAuthScopeDetected || len(r.ParseErrors) != 0 {
			t.Fatalf("expected oauth scope detected, got scope=%v errs=%+v", r.OAuthScopeDetected, r.ParseErrors)
		}
		findings := rules.EvaluateOAuth(r.Transports, r.OAuthScopeDetected, r.OAuthConfigIssues, nil, false)
		counts := make(map[string]int)
		for _, f := range findings {
			counts[f.ID]++
		}
		// 3 non-loopback http:// URLs + 3 weak PKCE (plain, [], require_pkce=False) = 6 INSECURE-CONFIG; 1 wildcard redirect_uri = 1 OPEN-REDIRECT.
		if counts["TRANSPORT-OAUTH-INSECURE-CONFIG"] != 6 || counts["TRANSPORT-OAUTH-OPEN-REDIRECT"] != 1 {
			t.Fatalf("unexpected OAuth findings counts=%v findings=%+v", counts, findings)
		}
	})
}
