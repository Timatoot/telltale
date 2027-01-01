package python

import (
	"testing"
)

const oauthCookieBase = `from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse
mcp = FastMCP("oauth")
app = mcp.streamable_http_app()
`

func TestPythonOAuthConsentCookieHygiene(t *testing.T) {
	for _, tc := range []struct {
		name   string
		src    string
		issues int
	}{
		{
			name: "weak_missing_host_and_samesite",
			src: `@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("oauth_state", "value", secure=True, httponly=True)
    return response
`,
			issues: 1,
		},
		{
			name: "weak_missing_secure",
			src: `@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", httponly=True, samesite="strict")
    return response
`,
			issues: 1,
		},
		{
			name: "weak_missing_httponly",
			src: `@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, samesite="lax")
    return response
`,
			issues: 1,
		},
		{
			name: "weak_samesite_none",
			src: `@app.post("/consent")
async def consent(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, httponly=True, samesite="none")
    return response
`,
			issues: 1,
		},
		{
			name: "hardened_host_cookie_clean",
			src: `@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.set_cookie("__Host-oauth_state", "value", secure=True, httponly=True, samesite="lax")
    return response
`,
		},
		{
			name: "unrelated_login_route_clean",
			src: `@app.get("/login")
async def login(request):
    response = JSONResponse({})
    response.set_cookie("session", "value", secure=False)
    return response
`,
		},
		{
			name: "weak_set_cookie_header_assignment",
			src: `@app.get("/consent")
async def consent(request):
    response = JSONResponse({})
    response.headers["Set-Cookie"] = "oauth_state=value; Path=/; Secure; HttpOnly; SameSite=Lax"
    return response
`,
			issues: 1,
		},
		{
			name: "hardened_set_cookie_header_assignment",
			src: `@app.get("/consent")
async def consent(request):
    response = JSONResponse({})
    response.headers["Set-Cookie"] = "__Host-oauth_state=value; Path=/; Secure; HttpOnly; SameSite=Strict"
    return response
`,
		},
		{
			name: "weak_headers_append",
			src: `@app.get("/authorize")
async def authorize(request):
    response = JSONResponse({})
    response.headers.append("Set-Cookie", "oauth_state=value; Secure; SameSite=Strict")
    return response
`,
			issues: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": oauthCookieBase + tc.src})
			if got := countIssues(r.OAuthConfigIssues, "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK"); got != tc.issues {
				t.Fatalf("cookie issues = %d, want %d: %+v", got, tc.issues, r.OAuthConfigIssues)
			}
		})
	}
}

func TestPythonOAuthConsentCookieViaRouteRegistration(t *testing.T) {
	r := extract(t, map[string]string{"server.py": oauthCookieBase + `from starlette.routing import Route

def authorize_route(request):
    response = JSONResponse({})
    response.set_cookie("oauth_state", "value", secure=True, httponly=True, samesite="strict")
    return response

routes = [Route("/authorize", endpoint=authorize_route)]
`})
	if got := countIssues(r.OAuthConfigIssues, "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK"); got != 1 {
		t.Fatalf("cookie issues via Route = %d, want 1: %+v", got, r.OAuthConfigIssues)
	}
}
