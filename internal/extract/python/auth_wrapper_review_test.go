package python

import "testing"

func TestSDKEnforcingAuthWrappers(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth bool
	}{
		{"RequireAuthMiddleware", true}, {"AuthContextMiddleware", false},
	} {
		module := "bearer_auth"
		if !tc.auth {
			module = "auth_context"
		}
		for _, use := range []string{`api = Wrap(api)`, `api.add_middleware(Wrap)`, `api = wrap(api)`} {
			r := extract(t, map[string]string{
				"wrapper.py": `from mcp.server.auth.middleware.` + module + ` import ` + tc.name + ` as Wrap
def wrap(app):
    return Wrap(app)
`,
				"server.py": `from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.` + module + ` import ` + tc.name + ` as Wrap
from wrapper import wrap
import uvicorn
mcp = FastMCP("test")
api = mcp.streamable_http_app()
` + use + `
uvicorn.run(api,host="0.0.0.0")
`,
			})
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
				t.Fatalf("%s %s: %+v", tc.name, use, r.Transports)
			}
			if r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "0.0.0.0" {
				t.Fatalf("lost wrapper listener: %+v", r.Transports)
			}
		}
	}
}

func TestUnprovenAuthWrapperDoesNotProtectApp(t *testing.T) {
	r := extract(t, map[string]string{
		"wrapper.py": `from mcp.server.auth.middleware.bearer_auth import RequireAuthMiddleware
def wrap(app):
    return RequireAuthMiddleware(unrelated)
`,
		"server.py": `from mcp.server.fastmcp import FastMCP
from wrapper import wrap
mcp = FastMCP("test")
api = mcp.streamable_http_app()
api = wrap(api)
`,
	})
	if len(r.Transports) != 1 || r.Transports[0].AuthDetected {
		t.Fatalf("%+v", r.Transports)
	}
}

func TestStarletteAuthenticationMiddlewareCrossFileWrapper(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wrapper  string
		wantAuth bool
	}{
		{
			name: "backend_present",
			wrapper: `from starlette.middleware.authentication import AuthenticationMiddleware
class Backend: pass
def wrap(app):
    return AuthenticationMiddleware(app, backend=Backend())
`,
			wantAuth: true,
		},
		{
			name: "backend_none_unprotected",
			wrapper: `from starlette.middleware.authentication import AuthenticationMiddleware
def wrap(app):
    return AuthenticationMiddleware(app, backend=None)
`,
			wantAuth: false,
		},
		{
			name: "missing_backend_unprotected",
			wrapper: `from starlette.middleware.authentication import AuthenticationMiddleware
def wrap(app):
    return AuthenticationMiddleware(app)
`,
			wantAuth: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{
				"wrapper.py": tc.wrapper,
				"server.py": `from mcp.server.fastmcp import FastMCP
from wrapper import wrap
import uvicorn
mcp = FastMCP("test")
api = mcp.streamable_http_app()
api = wrap(api)
uvicorn.run(api, host="0.0.0.0")
`,
			})
			if len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.wantAuth {
				t.Fatalf("%s: transports=%+v wantAuth=%t", tc.name, r.Transports, tc.wantAuth)
			}
			if r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "0.0.0.0" {
				t.Fatalf("%s: lost wrapper listener: %+v", tc.name, r.Transports)
			}
		})
	}
}
