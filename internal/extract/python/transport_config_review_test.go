package python

import (
	"fmt"
	"testing"
)

func TestFalsyTransportAuth(t *testing.T) {
	for _, auth := range []string{"None", "False", `""`, "0", "0.0", "[]", "{}", "()", "(False)"} {
		t.Run(auth, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": fmt.Sprintf(`from mcp.server.fastmcp import FastMCP
app = FastMCP("test", auth=%s)
app.run(transport="sse", host="0.0.0.0")
`, auth)})
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected {
				t.Fatalf("%+v", r.Transports)
			}
		})
	}
	for _, auth := range []string{"AuthSettings()", "provider"} {
		r := extract(t, map[string]string{"server.py": fmt.Sprintf(`from mcp.server.fastmcp import FastMCP
app = FastMCP("test", auth=%s)
app.run(transport="sse", host="0.0.0.0")
`, auth)})
		if len(r.Transports) != 1 || !r.Transports[0].AuthDetected {
			t.Fatalf("%+v", r.Transports)
		}
	}
}

func TestHTTPAppFactoryOptions(t *testing.T) {
	for _, method := range []string{"sse_app", "streamable_http_app"} {
		for _, config := range []string{"Security(enable_dns_rebinding_protection=True)", "local", "imported"} {
			t.Run(method+config, func(t *testing.T) {
				r := extract(t, map[string]string{
					"settings.py": `from mcp.server.transport_security import TransportSecuritySettings
security = TransportSecuritySettings(enable_dns_rebinding_protection=True)
`,
					"server.py": fmt.Sprintf(`from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings as Security
from fastapi import Depends
from fastapi.security import HTTPBearer
from settings import security as imported
local = Security(enable_dns_rebinding_protection=True)
app = FastMCP("test")
api = app.%s(host="0.0.0.0", transport_security=%s, dependencies=[Depends(HTTPBearer())])
`, method, config),
				})
				if len(r.Transports) != 1 {
					t.Fatalf("%+v", r)
				}
				tr := r.Transports[0]
				if tr.BindHost == nil || *tr.BindHost != "0.0.0.0" || !tr.DNSRebindingProtected || !tr.AuthDetected {
					t.Fatalf("%+v", tr)
				}
			})
		}
	}
	r := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
app = FastMCP("test")
api = app.streamable_http_app(host="0.0.0.0", transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
`})
	if len(r.Transports) != 1 || r.Transports[0].DNSRebindingProtected || r.Transports[0].AuthDetected {
		t.Fatalf("%+v", r.Transports)
	}
}

func TestSharedPythonRouterIsolation(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "0.0.0.0"} {
		r := extract(t, map[string]string{"server.py": fmt.Sprintf(`from fastapi import FastAPI, APIRouter, Depends
from fastapi.security import HTTPBearer
from mcp.server.sse import SseServerTransport
import uvicorn
router = APIRouter()
sse = SseServerTransport("/messages")
@router.get("/sse")
async def events(request):
    async with sse.connect_sse(request.scope, request.receive, request._send):
        pass
secured = FastAPI(dependencies=[Depends(HTTPBearer())])
open_app = FastAPI()
secured.include_router(router)
open_app.include_router(router)
uvicorn.run(secured, host="127.0.0.1")
uvicorn.run(open_app, host=%q)
`, host)})
		if len(r.Transports) != 2 {
			t.Fatalf("%+v", r.Transports)
		}
		protected, unprotected := 0, 0
		for _, tr := range r.Transports {
			if tr.AuthDetected {
				protected++
			} else {
				unprotected++
				if tr.BindHost == nil || *tr.BindHost != host {
					t.Fatalf("%+v", tr)
				}
			}
		}
		if protected != 1 || unprotected != 1 {
			t.Fatalf("%+v", r.Transports)
		}
	}
}

func TestTruthyCORSCredentials(t *testing.T) {
	for _, tc := range []struct {
		value   string
		enabled bool
	}{
		{"True", true}, {"1", true}, {`"true"`, true}, {"False", false}, {"0", false}, {`""`, false},
	} {
		r := extract(t, map[string]string{"server.py": fmt.Sprintf(`from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware
app = FastMCP("test")
api = app.sse_app()
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=%s)
`, tc.value)})
		if len(r.Transports) != 1 || !r.Transports[0].WildcardCORS || r.Transports[0].CredentialsCORS != tc.enabled {
			t.Fatalf("%s: %+v", tc.value, r.Transports)
		}
	}
}

func TestConstantConfigLists(t *testing.T) {
	for _, tc := range []struct {
		setup, origins, methods, redirects string
		cors                               bool
		issues                             int
	}{
		{`ORIGINS = ["*"]
METHODS = ["plain"]
REDIRECTS = ["*"]`, "ORIGINS", "METHODS", "REDIRECTS", true, 2},
		{`ORIGINS = ["*"]
ALIAS = ORIGINS
METHODS = []
REDIRECTS = ("*",)`, "ALIAS + []", "METHODS", "REDIRECTS", true, 2},
		{`ORIGINS = ["https://app.example.test"]
METHODS = ["S256"]
REDIRECTS = ["https://app.example.test/cb"]`, "ORIGINS", "METHODS", "REDIRECTS", false, 0},
		{`ORIGINS = ["*"]
ORIGINS.clear()
METHODS = dynamic()
REDIRECTS = dynamic()`, "ORIGINS", "METHODS", "REDIRECTS", false, 0},
	} {
		r := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP
from starlette.middleware.cors import CORSMiddleware
` + tc.setup + `
app = FastMCP("test")
api = app.sse_app()
api.add_middleware(CORSMiddleware, allow_origins=` + tc.origins + `, allow_credentials=True)
meta = {"code_challenge_methods_supported":` + tc.methods + `, "redirect_uris":` + tc.redirects + `}
`})
		if len(r.Transports) != 1 || r.Transports[0].WildcardCORS != tc.cors || len(r.OAuthConfigIssues) != tc.issues {
			t.Fatalf("%s: %+v", tc.setup, r)
		}
		if tc.issues == 2 {
			seenRules := map[string]bool{}
			for _, iss := range r.OAuthConfigIssues {
				seenRules[iss.RuleID] = true
			}
			if !seenRules["TRANSPORT-OAUTH-INSECURE-CONFIG"] || !seenRules["TRANSPORT-OAUTH-OPEN-REDIRECT"] {
				t.Fatalf("%s: unexpected OAuth issue kinds %+v", tc.setup, r.OAuthConfigIssues)
			}
		}
	}
}

func TestRouterOnlyHostIsUnresolved(t *testing.T) {
	r := extract(t, map[string]string{"server.py": `from mcp.server.fastmcp import FastMCP
app = FastMCP("test")
app.sse_app()
app.run(transport="sse")
`})
	if len(r.Transports) != 2 || !r.Transports[0].BindHostUnresolved || r.Transports[1].BindHostUnresolved {
		t.Fatalf("%+v", r.Transports)
	}
}
