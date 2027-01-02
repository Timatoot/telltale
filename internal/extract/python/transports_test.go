package python

import (
	"os"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/rules"
)

func TestTransportFixtures(t *testing.T) {
	for _, tc := range []struct {
		fixture, host   string
		auth, dns, cors bool
		findings        int
	}{
		{"transport_auth_benign", "::", true, true, false, 0},
		{"transport_auth_vuln", "0.0.0.0", false, false, true, 2},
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

func TestPythonDNSRebindingHelperFixtureControl(t *testing.T) {
	source, err := os.ReadFile("../../../testdata/fixtures/false_positive_transport_scoped/py_dns_host_origin_helper.py")
	if err != nil {
		t.Fatal(err)
	}
	const helperArg = `, transport_security=host_origin_protection`
	control := strings.Replace(string(source), helperArg, "", 1)
	if control == string(source) {
		t.Fatalf("fixture must pass transport_security=host_origin_protection: %s", source)
	}
	for _, tc := range []struct {
		name   string
		source string
		dnsHit bool
	}{
		{name: "helper_suppresses_dns_rebinding", source: string(source)},
		{name: "control_without_helper_triggers_dns_rebinding", source: control, dnsHit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"py_dns_host_origin_helper.py": tc.source})
			if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
				t.Fatalf("unexpected extraction: %+v", r)
			}
			tr := r.Transports[0]
			if tr.Kind != "streamable_http" || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" ||
				tr.BindHostUnresolved || tr.DNSRebindingDisabledExplicit || tr.WildcardAllowedHosts ||
				tr.DNSRebindingProtected != !tc.dnsHit || tr.ExplicitHostOrigin != !tc.dnsHit {
				t.Fatalf("unexpected transport flags (wantDNS=%v): %+v", tc.dnsHit, tr)
			}
			var dnsTrigger string
			var missingAuth bool
			for _, finding := range rules.EvaluateTransports(r.Transports, false) {
				switch finding.ID {
				case "TRANSPORT-DNS-REBINDING":
					if dnsTrigger != "" || len(finding.Evidence) != 1 {
						t.Fatalf("unexpected DNS-rebinding finding: %+v", finding)
					}
					dnsTrigger = finding.Evidence[0].Detail
				case "TRANSPORT-MISSING-AUTH":
					if missingAuth || len(finding.Evidence) != 1 || finding.Evidence[0].Detail != "missing_auth" {
						t.Fatalf("unexpected missing-auth finding: %+v", finding)
					}
					missingAuth = true
				default:
					t.Fatalf("unexpected finding: %+v", finding)
				}
			}
			if !missingAuth {
				t.Fatal("missing expected TRANSPORT-MISSING-AUTH finding")
			}
			if tc.dnsHit {
				if dnsTrigger != "missing_host_origin_check" {
					t.Fatalf("DNS-rebinding trigger = %q, want missing_host_origin_check", dnsTrigger)
				}
			} else if dnsTrigger != "" {
				t.Fatalf("helper-protected transport emitted DNS-rebinding trigger %q", dnsTrigger)
			}
		})
	}
}

func TestPythonDNSRebindingExplicitExtensions(t *testing.T) {
	readFixture := func(t *testing.T, name string) string {
		t.Helper()
		var data []byte
		var err error
		switch name {
		case "vuln.py":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/vuln.py")
		case "benign.py":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/benign.py")
		case "cli_vuln.py":
			data, err = os.ReadFile("../../../testdata/fixtures/transport_dns_rebinding_explicit/cli_vuln.py")
		default:
			t.Fatalf("unknown fixture %q", name)
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	t.Run("fixtures", func(t *testing.T) {
		vuln := extract(t, map[string]string{"vuln.py": readFixture(t, "vuln.py")})
		if len(vuln.Transports) != 3 || len(vuln.ParseErrors) != 0 {
			t.Fatalf("unexpected vuln extraction: %+v", vuln)
		}
		if !vuln.Transports[0].DNSRebindingDisabledExplicit || vuln.Transports[0].WildcardAllowedHosts ||
			vuln.Transports[1].DNSRebindingDisabledExplicit || !vuln.Transports[1].WildcardAllowedHosts ||
			vuln.Transports[2].DNSRebindingDisabledExplicit || !vuln.Transports[2].WildcardAllowedHosts {
			t.Fatalf("unexpected vuln flags: %+v", vuln.Transports)
		}
		hits := rules.EvaluateTransports(vuln.Transports, false)
		if len(hits) != 3 {
			t.Fatalf("got findings %+v, want 3 DNS-rebinding findings", hits)
		}
		wantAnchors := []string{"dns_rebinding_disabled", "wildcard_allowed_hosts", "wildcard_allowed_hosts"}
		for i, hit := range hits {
			if hit.ID != "TRANSPORT-DNS-REBINDING" || len(hit.Evidence) != 1 || hit.Evidence[0].Detail != wantAnchors[i] {
				t.Fatalf("finding %d = %+v", i, hit)
			}
		}

		benign := extract(t, map[string]string{"benign.py": readFixture(t, "benign.py")})
		if len(benign.Transports) != 1 || len(benign.ParseErrors) != 0 {
			t.Fatalf("unexpected benign extraction: %+v", benign)
		}
		tr := benign.Transports[0]
		if !tr.DNSRebindingProtected || tr.DNSRebindingDisabledExplicit || tr.WildcardAllowedHosts {
			t.Fatalf("unexpected benign flags: %+v", tr)
		}
		if hits := rules.EvaluateTransports(benign.Transports, false); len(hits) != 0 {
			t.Fatalf("benign fixture emitted findings: %+v", hits)
		}

		cli := extract(t, map[string]string{"cli_vuln.py": readFixture(t, "cli_vuln.py")})
		if len(cli.Transports) != 1 || len(cli.ParseErrors) != 0 || !cli.Transports[0].WildcardAllowedHosts {
			t.Fatalf("unexpected CLI extraction: %+v", cli)
		}
		hits = rules.EvaluateTransports(cli.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-DNS-REBINDING" || hits[0].Evidence[0].Detail != "wildcard_allowed_hosts" {
			t.Fatalf("unexpected CLI findings: %+v", hits)
		}
	})

	t.Run("FastMCP keyword and TrustedHostMiddleware wildcard", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
from mcp.server.fastmcp import FastMCP
from starlette.middleware.trustedhost import TrustedHostMiddleware

direct = FastMCP("direct", enable_dns_rebinding_protection=False)
direct.run(transport="sse", host="127.0.0.1")

wild_hosts = FastMCP("wild-hosts", allowed_origins=["*"])
api = wild_hosts.sse_app()
api.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])
`})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected extraction: %+v", r)
		}
		if !r.Transports[0].DNSRebindingDisabledExplicit || r.Transports[0].WildcardAllowedHosts {
			t.Fatalf("direct transport flags: %+v", r.Transports[0])
		}
		if r.Transports[1].DNSRebindingDisabledExplicit || !r.Transports[1].WildcardAllowedHosts {
			t.Fatalf("middleware transport flags: %+v", r.Transports[1])
		}
	})

	for _, form := range []string{
		`args = ["server.py", "--allowed-hosts", "*"]`,
		`args = ["server.py", "--allowed-hosts=*"]`,
		`args = "server.py --allowed-hosts *"`,
		`args = "server.py --allowed-hosts=*"`,
	} {
		t.Run("CLI form "+form, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": `
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("cli", auth=object())
` + form + `
mcp.run(transport="streamable-http", host="127.0.0.1")
`})
			if len(r.Transports) != 1 || len(r.ParseErrors) != 0 || !r.Transports[0].WildcardAllowedHosts {
				t.Fatalf("unexpected extraction: %+v", r)
			}
		})
	}
}

func TestPythonSettingsHostAssignments(t *testing.T) {
	t.Run("env default settings host resolves wildcard bind", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("settings")
host = os.environ.get("MCP_HOST", "0.0.0.0")
mcp.settings.host = host
mcp.run(transport="streamable-http")
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.Kind != "streamable_http" || tr.BindHost == nil || *tr.BindHost != "0.0.0.0" ||
			tr.BindHostSource != "env_default" || tr.BindHostUnresolved || tr.DNSRebindingProtected {
			t.Fatalf("%+v", tr)
		}
		hits := rules.EvaluateTransports(r.Transports, false)
		if len(hits) != 1 || hits[0].ID != "TRANSPORT-UNAUTH-EXPOSED" {
			t.Fatalf("unexpected findings: %+v", hits)
		}
	})

	t.Run("loopback literal settings host keeps framework DNS default", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("settings")
mcp.settings.host = "127.0.0.1"
mcp.run(transport="streamable-http")
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "127.0.0.1" || tr.BindHostSource != "" ||
			tr.BindHostUnresolved || !tr.DNSRebindingProtected {
			t.Fatalf("%+v", tr)
		}
	})

	t.Run("unresolved settings host fails closed", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("settings")
mcp.settings.host = current_host()
mcp.run(transport="streamable-http")
`})
		if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
			t.Fatalf("%+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost != nil || !tr.BindHostUnresolved || tr.DNSRebindingProtected {
			t.Fatalf("%+v", tr)
		}
	})
}

func TestPythonCrossFileTransportEnvCORSAndOAuth(t *testing.T) {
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

func TestPythonBaseHTTPMiddlewareConditionalAppAuth(t *testing.T) {
	t.Run("if-else streamable_http and sse with add_middleware and direct wrapping", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			attach string
		}{
			{
				name: "add_middleware",
				attach: `
    inner_app.add_middleware(BearerAuthMiddleware)
    uvicorn.run(inner_app, host="127.0.0.1")`,
			},
			{
				name: "direct_wrap_new_var",
				attach: `
    app = BearerAuthMiddleware(inner_app)
    uvicorn.run(app, host="127.0.0.1")`,
			},
			{
				name: "direct_wrap_self_reassign",
				attach: `
    inner_app = BearerAuthMiddleware(inner_app)
    uvicorn.run(inner_app, host="127.0.0.1")`,
			},
			{
				name: "direct_wrap_inline",
				attach: `
    uvicorn.run(BearerAuthMiddleware(inner_app), host="127.0.0.1")`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := extract(t, map[string]string{"server.py": `
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

mcp = FastMCP("thick")
AUTH_TOKEN = "expected-token"

def serve(transport: str):
    if transport == "streamable-http":
        inner_app = mcp.streamable_http_app()
    else:
        inner_app = mcp.sse_app()

    class BearerAuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            """Require bearer auth on MCP endpoints."""
            if request.url.path == "/health":
                return await call_next(request)
            auth = request.headers.get("authorization", "")
            token = auth.removeprefix("Bearer ").strip()
            if not auth.startswith("Bearer ") or not secrets.compare_digest(token, AUTH_TOKEN):
                return JSONResponse({"error": "Unauthorized"}, 401)
            return await call_next(request)
` + tc.attach + "\n"})
				if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
					t.Fatalf("unexpected result: %+v", r)
				}
				for _, tr := range r.Transports {
					if !tr.AuthDetected || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
						t.Fatalf("expected auth+host on both branches, got %+v", tr)
					}
				}
				for _, hit := range rules.EvaluateTransports(r.Transports, false) {
					if hit.ID == "TRANSPORT-MISSING-AUTH" || hit.ID == "TRANSPORT-UNAUTH-EXPOSED" {
						t.Fatalf("unexpected auth finding: %+v", hit)
					}
				}
			})
		}
	})

	t.Run("branch isolation and ternary conditional app", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse

mcp = FastMCP("branch")

class BearerAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not secrets.compare_digest(token, "tok"):
            return PlainTextResponse("Unauthorized", 401)
        return await call_next(request)

if mode == "http":
    inner_app = mcp.streamable_http_app()
    inner_app.add_middleware(CORSMiddleware, allow_origins=["*"])
else:
    inner_app = mcp.sse_app()

inner_app.add_middleware(BearerAuthMiddleware)
uvicorn.run(inner_app, host="127.0.0.1")

ternary_app = mcp.streamable_http_app() if use_http else mcp.sse_app()
ternary_app = BearerAuthMiddleware(ternary_app)
uvicorn.run(ternary_app, host="127.0.0.1")
`})
		if len(r.Transports) != 4 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		if !r.Transports[0].WildcardCORS || r.Transports[1].WildcardCORS {
			t.Fatalf("branch-specific CORS leaked across if/else: %+v", r.Transports[:2])
		}
		for i, tr := range r.Transports {
			if !tr.AuthDetected || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
				t.Fatalf("transport[%d] missing auth or host: %+v", i, tr)
			}
		}
	})

	t.Run("imported BaseHTTPMiddleware isolates distinct callers", func(t *testing.T) {
		r := extract(t, map[string]string{
			"auth.py": `
import hmac
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

class BearerAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        auth = request.headers.get("authorization", "")
        if not hmac.compare_digest(auth, "Bearer secret"):
            return Response("Forbidden", 403)
        return await call_next(request)
`,
			"s1.py": `
import uvicorn
from mcp.server.fastmcp import FastMCP
from auth import BearerAuthMiddleware

mcp = FastMCP("one")
app = BearerAuthMiddleware(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`,
			"s2.py": `
import uvicorn
from mcp.server.fastmcp import FastMCP
from auth import BearerAuthMiddleware

mcp = FastMCP("two")
app = BearerAuthMiddleware(mcp.sse_app())
uvicorn.run(app, host="0.0.0.0")
`,
		})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		hosts := make(map[string]bool)
		for _, tr := range r.Transports {
			if !tr.AuthDetected || tr.BindHost == nil {
				t.Fatalf("expected auth and host: %+v", tr)
			}
			hosts[*tr.BindHost] = true
		}
		if !hosts["127.0.0.1"] || !hosts["0.0.0.0"] {
			t.Fatalf("expected isolated hosts across callers, got %+v", r.Transports)
		}
	})

	t.Run("dispatch auth guard patterns accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "split_and_compare_digest",
				body: `
        expected = os.getenv("MCP_TOKEN", "")
        if not expected:
            raise RuntimeError("MCP_TOKEN is required")
        auth = request.headers.get("authorization", "")
        parts = auth.split(" ", 1)
        if len(parts) != 2 or not secrets.compare_digest(parts[1], expected):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "partition_tuple_unpack_and_health_set",
				body: `
        path = request.url.path
        if path in ("/health", "/ready"):
            return await call_next(request)
        auth = request.headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not secrets.compare_digest(token, TOKEN):
            logger.warning("denied")
            return JSONResponse({"error": "Unauthorized"}, status.HTTP_401_UNAUTHORIZED)
        return await call_next(request)`,
			},
			{
				name: "demorgan_not_and",
				body: `
        auth = request.headers.get("authorization", "")
        if not (auth.startswith("Bearer ") and secrets.compare_digest(auth[7:], TOKEN)):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "early_allow_with_fallthrough_401",
				body: `
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer ") and secrets.compare_digest(auth.removeprefix("Bearer "), TOKEN):
            return await call_next(request)
        return JSONResponse({"error": "Unauthorized"}, 401)`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := extract(t, map[string]string{"server.py": `
import os
import secrets
import uvicorn
from fastapi import status
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

TOKEN = "secret"
mcp = FastMCP("guard")

class AuthMW(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
` + tc.body + `

app = AuthMW(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`})
				if len(r.Transports) != 1 || len(r.ParseErrors) != 0 || !r.Transports[0].AuthDetected {
					t.Fatalf("%s: expected AuthDetected=true, got %+v", tc.name, r)
				}
			})
		}
	})

	t.Run("fail-closed dispatch rejection cases remain unauthenticated", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "non_401_403_positional_status",
				body: `
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"ok": True}, 200)
        return await call_next(request)`,
			},
			{
				name: "optional_auth_bypass_before_guard",
				body: `
        if not self.token:
            return await call_next(request)
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, self.token):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "non_health_path_bypass",
				body: `
        if request.url.path == "/sse":
            return await call_next(request)
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "optional_and_guard",
				body: `
        auth = request.headers.get("authorization", "")
        if self.token and not secrets.compare_digest(auth, self.token):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "inverted_compare_digest",
				body: `
        auth = request.headers.get("authorization", "")
        if secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "tautological_compare_digest",
				body: `
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, auth):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "empty_compare_digest",
				body: `
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, ""):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "non_empty_or_fallback_header",
				body: `
        auth = request.headers.get("authorization") or "default"
        if not secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "post_dispatch_auth_check",
				body: `
        response = await call_next(request)
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return response`,
			},
			{
				name: "passthrough_middleware_without_auth",
				body: `
        return await call_next(request)`,
			},
			{
				name: "rhs_not_in_fallthrough_bypass",
				body: `
        auth = request.headers.get("authorization", "")
        if "admin" not in auth:
            return await call_next(request)
        return JSONResponse({"error": "Unauthorized"}, 401)`,
			},
			{
				name: "split_sequence_truthiness_bypass",
				body: `
        parts = request.headers.get("authorization", "").split(" ")
        if not parts:
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "partition_sequence_truthiness_bypass",
				body: `
        auth = request.headers.get("authorization", "")
        if not auth.partition(" "):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "chained_not_eq_false_bypass",
				body: `
        auth = request.headers.get("authorization", "")
        if (not auth) == False:
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "string_ne_false_fallthrough_bypass",
				body: `
        auth = request.headers.get("authorization", "")
        if auth != False:
            return await call_next(request)
        return JSONResponse({"error": "Unauthorized"}, 401)`,
			},
			{
				name: "is_not_none_fallthrough_bypass",
				body: `
        auth = request.headers.get("authorization", "")
        if auth is not None:
            return await call_next(request)
        return JSONResponse({"error": "Unauthorized"}, 401)`,
			},
			{
				name: "tautological_derived_compare_digest",
				body: `
        auth = request.headers.get("authorization", "")
        token = auth.strip()
        if not secrets.compare_digest(token, (auth)):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "startswith_tuple_with_empty_prefix",
				body: `
        auth = request.headers.get("authorization", "")
        if not auth.startswith(("Bearer ", "")):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "non_empty_headers_get_default",
				body: `
        auth = request.headers.get("authorization", TOKEN)
        if not secrets.compare_digest(auth, TOKEN):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
			{
				name: "pre_guard_env_default_calls_call_next",
				body: `
        expected = os.getenv("TOKEN", await call_next(request))
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, expected):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := extract(t, map[string]string{"server.py": `
import os
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

TOKEN = "secret"
mcp = FastMCP("weak")

class WeakMW(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
` + tc.body + `

app = WeakMW(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`})
				if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
					t.Fatalf("%s: unexpected result: %+v", tc.name, r)
				}
				if r.Transports[0].AuthDetected {
					t.Fatalf("%s: expected AuthDetected=false, got %+v", tc.name, r.Transports[0])
				}
				if r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "127.0.0.1" {
					t.Fatalf("%s: expected BindHost=127.0.0.1 preserved, got %+v", tc.name, r.Transports[0])
				}
			})
		}
	})

	t.Run("elif nested if and if-without-else branch joins", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

mcp = FastMCP("branches")

class AuthMW(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, "Bearer tok"):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)

if mode == "http":
    if nested:
        app1 = mcp.streamable_http_app()
    else:
        app1 = mcp.sse_app()
elif mode == "sse":
    app1 = mcp.sse_app()
else:
    app1 = mcp.streamable_http_app()

app1.add_middleware(AuthMW)
uvicorn.run(app1, host="127.0.0.1")

app2 = mcp.sse_app()
if upgrade:
    app2 = mcp.streamable_http_app()
app2 = AuthMW(app2)
uvicorn.run(app2, host="127.0.0.1")
`})
		if len(r.Transports) != 6 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		for i, tr := range r.Transports {
			if !tr.AuthDetected || tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
				t.Fatalf("transport[%d] missing auth or host: %+v", i, tr)
			}
		}
	})

	t.Run("local function shadowing does not leak auth to outer module app", func(t *testing.T) {
		r := extract(t, map[string]string{"server.py": `
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

mcp = FastMCP("shadow")

class AuthMW(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, "Bearer tok"):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)

app = mcp.streamable_http_app()

def configure_other(mode: str):
    if mode == "sse":
        app = mcp.sse_app()
    app.add_middleware(AuthMW)

uvicorn.run(app, host="127.0.0.1")
`})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		if r.Transports[0].AuthDetected {
			t.Fatalf("module app wrongly inherited local function auth: %+v", r.Transports)
		}
		if !r.Transports[1].AuthDetected {
			t.Fatalf("local function app should be authenticated: %+v", r.Transports)
		}
	})

	t.Run("mixed local and imported branch isolates local-only middleware", func(t *testing.T) {
		r := extract(t, map[string]string{
			"other.py": `
from mcp.server.fastmcp import FastMCP
other_app = FastMCP("other").streamable_http_app()
`,
			"server.py": `
import secrets
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
import other

mcp = FastMCP("local")

class AuthMW(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        auth = request.headers.get("authorization", "")
        if not secrets.compare_digest(auth, "Bearer tok"):
            return JSONResponse({"error": "Unauthorized"}, 401)
        return await call_next(request)

if cond:
    app = mcp.streamable_http_app()
    app.add_middleware(AuthMW)
else:
    app = other.other_app

uvicorn.run(app, host="127.0.0.1")
`,
		})
		if len(r.Transports) != 2 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected result: %+v", r)
		}
		byPath := make(map[string]bool)
		for _, tr := range r.Transports {
			if tr.BindHost == nil || *tr.BindHost != "127.0.0.1" {
				t.Fatalf("expected shared listener host on both branches: %+v", tr)
			}
			byPath[tr.Location.Path] = tr.AuthDetected
		}
		if !byPath["server.py"] || byPath["other.py"] {
			t.Fatalf("expected server.py AuthDetected=true and other.py AuthDetected=false, got %+v", r.Transports)
		}
	})

	t.Run("settings.host recognizes full loopback set for framework default DNS", func(t *testing.T) {
		for _, host := range []string{"127.0.0.2", "[::1]", "LOCALHOST."} {
			r := extract(t, map[string]string{
				"server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"srv\")\nmcp.settings.host = \"" + host + "\"\nmcp.run(transport=\"streamable-http\")\n",
			})
			if len(r.Transports) != 1 || len(r.ParseErrors) != 0 {
				t.Fatalf("host %q unexpected result: %+v", host, r)
			}
			tr := r.Transports[0]
			if tr.BindHost == nil || *tr.BindHost != host || !tr.DNSRebindingProtected {
				t.Fatalf("host %q expected FrameworkDefaultDNS -> DNSRebindingProtected=true, got %+v", host, tr)
			}
		}
	})
}
