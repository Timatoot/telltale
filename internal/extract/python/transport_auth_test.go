package python

import "testing"

func TestPythonRouteScopedMiddlewareAuth(t *testing.T) {
	base := `import os
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

mcp = FastMCP("test")

class Gate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
`
	suffix := `
        return await call_next(request)

app: ASGIApp = Gate(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`
	for _, tc := range []struct {
		name string
		body string
		auth bool
	}{
		{
			name: "mcp_prefix_with_type_annotated_assignment",
			body: `        expected = f"Bearer {os.environ.get('TOKEN', '')}"
        if request.url.path.startswith("/mcp") and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
		{
			name: "mcp_exact_path",
			body: `        expected = os.environ.get("TOKEN", "")
        if request.url.path == "/mcp" and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=403)`,
			auth: false,
		},
		{
			name: "fail_open_missing_env_token_guard",
			body: `        token = os.environ.get("TOKEN", "")
        if request.url.path.startswith("/mcp") and token and request.headers.get("authorization") != token:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
		{
			name: "fail_open_nested_secret_guard",
			body: `        token = os.environ.get("TOKEN", "")
        if token and (request.url.path.startswith("/mcp") and request.headers.get("authorization") != token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
		{
			name: "wrong_admin_path",
			body: `        expected = os.environ.get("TOKEN", "")
        if request.url.path.startswith("/admin") and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
		{
			name: "wrong_mcp2_path",
			body: `        expected = os.environ.get("TOKEN", "")
        if request.url.path.startswith("/mcp2") and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.body + suffix})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
				t.Fatalf("auth=%v want=%v errs=%+v transports=%+v", r.Transports, tc.auth, r.ParseErrors, r.Transports)
			}
		})
	}
}

func TestPythonHeaderGuardEmptyEnvSecretFailClosed(t *testing.T) {
	base := `import os
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

mcp = FastMCP("test")

class Gate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
`
	suffix := `
        return await call_next(request)

app: ASGIApp = Gate(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")
`
	for _, tc := range []struct {
		name string
		body string
		auth bool
	}{
		{
			name: "subscript_env_is_fail_closed",
			body: `        expected = os.environ["TOKEN"]
        if request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: true,
		},
		{
			name: "getenv_with_raise_guard",
			body: `        expected = os.getenv("TOKEN")
        if not expected:
            raise RuntimeError("TOKEN is required")
        if request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: true,
		},
		{
			name: "empty_default_with_raise_guard",
			body: `        expected = os.environ.get("TOKEN", "")
        if not expected:
            raise RuntimeError("TOKEN is required")
        if request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: true,
		},
		{
			name: "combined_fail_closed_or_guard",
			body: `        expected = os.environ.get("TOKEN", "")
        if not expected or request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: true,
		},
		{
			name: "guarded_token_formatted_into_bearer",
			body: `        token = os.environ.get("TOKEN", "")
        if not token:
            raise RuntimeError("TOKEN is required")
        expected = f"Bearer {token}"
        if request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: true,
		},
		{
			name: "inline_empty_default_is_not_auth",
			body: `        if request.headers.get("authorization") != os.environ.get("TOKEN", ""):
            return JSONResponse({"error": "unauthorized"}, status_code=401)`,
			auth: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.body + suffix})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
				t.Fatalf("auth=%v want=%v errs=%+v transports=%+v", r.Transports, tc.auth, r.ParseErrors, r.Transports)
			}
		})
	}
}

func TestPythonMCPPathAuthScopedToStreamableHTTP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mcpDecl string
		attach  string
		auth    bool
	}{
		{
			name:    "sse_app_ignores_mcp_path_guard",
			mcpDecl: `mcp = FastMCP("test")`,
			attach: `app: ASGIApp = BearerGate(mcp.sse_app())
uvicorn.run(app, host="127.0.0.1")`,
			auth: false,
		},
		{
			name:    "streamable_http_app_honors_mcp_path_guard",
			mcpDecl: `mcp = FastMCP("test")`,
			attach: `app: ASGIApp = BearerGate(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")`,
			auth: true,
		},
		{
			name:    "custom_streamable_http_path_fails_closed",
			mcpDecl: `mcp = FastMCP("test", streamable_http_path="/custom")`,
			attach: `app: ASGIApp = BearerGate(mcp.streamable_http_app())
uvicorn.run(app, host="127.0.0.1")`,
			auth: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import os
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

` + tc.mcpDecl + `

class BearerGate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        expected = f"Bearer {os.environ['TOKEN']}"
        if request.url.path.startswith("/mcp") and request.headers.get("authorization") != expected:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)

` + tc.attach + "\n"
			r := extract(t, map[string]string{"server.py": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
				t.Fatalf("auth=%v want=%v errs=%+v transports=%+v", r.Transports, tc.auth, r.ParseErrors, r.Transports)
			}
		})
	}
}

func TestPythonRawASGIAuthMiddleware(t *testing.T) {
	base := `import hmac
import os
from mcp.server.fastmcp import FastMCP
import uvicorn

mcp = FastMCP("test")

class ApiKeyMiddleware:
    def __init__(self, app, api_key: str):
        self.app = app
        self.api_key = api_key

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = dict(scope.get("headers", []))
            provided = headers.get(b"x-api-key", b"").decode()
`
	for _, tc := range []struct {
		name   string
		guard  string
		tail   string
		attach string
		auth   bool
	}{
		{
			name: "fail_closed_compare_digest_assigned",
			guard: `            if not self.api_key or not hmac.compare_digest(provided, self.api_key):
                await send({"type": "http.response.start", "status": 401, "headers": []})
                await send({"type": "http.response.body", "body": b"{}"})
                return
`,
			tail: "        await self.app(scope, receive, send)\n",
			attach: `app = ApiKeyMiddleware(mcp.streamable_http_app(), api_key=os.environ.get("KEY", ""))
uvicorn.run(app, host="0.0.0.0")`,
			auth: true,
		},
		{
			name: "fail_closed_inequality_inlined",
			guard: `            if not self.api_key or provided != self.api_key:
                await send({"type": "http.response.start", "status": 403})
                return
`,
			tail:   "        await self.app(scope, receive, send)\n",
			attach: `uvicorn.run(ApiKeyMiddleware(mcp.streamable_http_app(), api_key="secret"), host="127.0.0.1")`,
			auth:   true,
		},
		{
			name: "fail_open_missing_empty_secret_check",
			guard: `            if not hmac.compare_digest(provided, self.api_key):
                await send({"type": "http.response.start", "status": 401})
                return
`,
			tail: "        await self.app(scope, receive, send)\n",
			attach: `app = ApiKeyMiddleware(mcp.streamable_http_app(), api_key=os.environ.get("KEY", ""))
uvicorn.run(app, host="0.0.0.0")`,
			auth: false,
		},
		{
			name: "opaque_status_200",
			guard: `            if not self.api_key or provided != self.api_key:
                await send({"type": "http.response.start", "status": 200})
                return
`,
			tail: "        await self.app(scope, receive, send)\n",
			attach: `app = ApiKeyMiddleware(mcp.streamable_http_app(), api_key="secret")
uvicorn.run(app, host="127.0.0.1")`,
			auth: false,
		},
		{
			name: "missing_return_after_send",
			guard: `            if not self.api_key or provided != self.api_key:
                await send({"type": "http.response.start", "status": 401})
`,
			tail: "        await self.app(scope, receive, send)\n",
			attach: `app = ApiKeyMiddleware(mcp.streamable_http_app(), api_key="secret")
uvicorn.run(app, host="127.0.0.1")`,
			auth: false,
		},
		{
			name:  "forward_before_auth_guard",
			guard: "",
			tail: `        await self.app(scope, receive, send)
        if not self.api_key or provided != self.api_key:
            await send({"type": "http.response.start", "status": 401})
            return
`,
			attach: `app = ApiKeyMiddleware(mcp.streamable_http_app(), api_key="secret")
uvicorn.run(app, host="127.0.0.1")`,
			auth: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := base + tc.guard + tc.tail + "\n" + tc.attach + "\n"
			r := extract(t, map[string]string{"server.py": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].AuthDetected != tc.auth {
				t.Fatalf("auth=%v want=%v errs=%+v transports=%+v", r.Transports, tc.auth, r.ParseErrors, r.Transports)
			}
		})
	}
}
