package python

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func hasIssue(issues []model.OAuthIssue, ruleID string) bool {
	for _, issue := range issues {
		if issue.RuleID == ruleID {
			return true
		}
	}
	return false
}

func countIssues(issues []model.OAuthIssue, ruleID string) int {
	count := 0
	for _, issue := range issues {
		if issue.RuleID == ruleID {
			count++
		}
	}
	return count
}

func TestPythonOAuthMissingAudience(t *testing.T) {
	base := `from mcp.server.fastmcp import FastMCP
import jwt
mcp = FastMCP("aud")
app = mcp.streamable_http_app()
`
	for _, tc := range []struct {
		name  string
		src   string
		issue bool
	}{
		{
			name: "jwt_decode_missing_audience",
			src: `def verify(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])
`,
			issue: true,
		},
		{
			name: "jwt_decode_verify_aud_false",
			src: `def verify(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_aud": False})
`,
			issue: true,
		},
		{
			name: "jwt_decode_with_audience",
			src: `def verify(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"], audience=EXPECTED_AUDIENCE)
`,
		},
		{
			name: "jwt_decode_manual_aud_check",
			src: `def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != EXPECTED_AUDIENCE:
        raise ValueError("bad audience")
    return claims
`,
		},
		{
			name: "jwt_decode_resource_check",
			src: `def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims["resource"] != EXPECTED_RESOURCE:
        raise ValueError("bad resource")
    return claims
`,
		},
		{
			name: "jwt_decode_client_id_check",
			src: `def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims["client_id"] != EXPECTED_CLIENT:
        raise ValueError("bad client")
    return claims
`,
		},
		{
			name: "jwt_decode_rfc7662_introspection",
			src: `def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    info = requests.post(INTROSPECTION_URL, data={"token": token}).json()
    if info.get("active") and info.get("aud") == EXPECTED_AUDIENCE:
        return claims
    raise ValueError("invalid token")
`,
		},
		{
			name: "verify_token_no_checks",
			src: `def verify_token(token):
    return parse_token(token)
`,
			issue: true,
		},
		{
			name: "verify_access_token_no_checks",
			src: `def verify_access_token(token):
    return parse_token(token)
`,
			issue: true,
		},
		{
			name: "verify_token_with_resource_check",
			src: `def verify_token(token):
    claims = parse_token(token)
    if claims.get("resource") != RESOURCE_URL:
        raise ValueError("bad resource")
    return claims
`,
		},
		{
			name: "verify_access_token_with_introspection",
			src: `def verify_access_token(token):
    info = introspect_token(token)
    if not info.get("active") or info.get("aud") != AUDIENCE:
        raise ValueError("inactive token")
    return info
`,
		},
		{
			name: "verify_access_token_active_only_introspection_with_client_id_return",
			src: `def verify_access_token(token):
    info = introspect_token(token)
    if not info.get("active"):
        raise ValueError("inactive token")
    return {"token": token, "client_id": info.client_id}
`,
			issue: true,
		},
		{
			name: "jwt_decode_numeric_local_expected_aud_does_not_suppress",
			src: `def verify(token):
    expected_aud = 1
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims["aud"] != expected_aud:
        raise ValueError("bad aud")
`,
			issue: true,
		},
		{
			name: "jwt_decode_module_bool_expected_aud_does_not_suppress",
			src: `EXPECTED_AUD = True
def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != EXPECTED_AUD:
        raise ValueError("bad aud")
`,
			issue: true,
		},
		{
			name: "jwt_decode_empty_local_expected_aud_does_not_suppress",
			src: `def verify(token):
    expected_aud = ""
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != expected_aud:
        raise ValueError("bad aud")
`,
			issue: true,
		},
		{
			name: "jwt_decode_dynamic_expected_aud_does_not_suppress",
			src: `def verify(token):
    expected_aud = get_expected_aud()
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != expected_aud:
        raise ValueError("bad aud")
`,
			issue: true,
		},
		{
			name: "jwt_decode_configured_string_constant_suppresses",
			src: `EXPECTED_AUD = "https://mcp.example"
def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != EXPECTED_AUD:
        raise ValueError("bad aud")
`,
		},
		{
			name: "jwt_decode_configured_env_value_suppresses",
			src: `import os
EXPECTED_AUD = os.environ["AUDIENCE"]
def verify(token):
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    if claims.get("aud") != EXPECTED_AUD:
        raise ValueError("bad aud")
`,
		},
		{
			name: "jwt_decode_unrelated_local_aud_variable_does_not_suppress",
			src: `def verify(token):
    aud = 1
    if aud == 1:
        return True
    return jwt.decode(token, SECRET, algorithms=["HS256"])
`,
			issue: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countIssues(r.OAuthConfigIssues, ruleOAuthMissingAudience)
			if tc.issue && got == 0 {
				t.Fatalf("expected missing audience issue, got %+v", r.OAuthConfigIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected missing audience issue: %+v", r.OAuthConfigIssues)
			}
			for _, issue := range r.OAuthConfigIssues {
				if issue.RuleID == ruleOAuthMissingAudience && !issue.RequiresOAuthScope {
					t.Fatalf("missing audience issue must require oauth scope: %+v", issue)
				}
			}
		})
	}
}

func TestPythonJWTAudienceKwargValidation(t *testing.T) {
	base := `import os
from mcp.server.fastmcp import FastMCP
import jwt
mcp = FastMCP("aud-kwarg")
app = mcp.streamable_http_app()
EXPECTED_AUDIENCE = "https://mcp.example"
`
	for _, tc := range []struct {
		name  string
		src   string
		issue bool
	}{
		{
			name:  "empty_string_audience_rejected",
			src:   `def verify(token): return jwt.decode(token, SECRET, algorithms=["HS256"], audience="")`,
			issue: true,
		},
		{
			name:  "boolean_audience_rejected",
			src:   `def verify(token): return jwt.decode(token, SECRET, algorithms=["HS256"], audience=False)`,
			issue: true,
		},
		{
			name:  "numeric_audience_rejected",
			src:   `def verify(token): return jwt.decode(token, SECRET, algorithms=["HS256"], audience=0)`,
			issue: true,
		},
		{
			name: "claim_expression_audience_rejected",
			src: `def verify(token):
    claims = get_claims(token)
    return jwt.decode(token, SECRET, algorithms=["HS256"], audience=claims.get("aud"))
`,
			issue: true,
		},
		{
			name: "empty_default_env_audience_rejected",
			src: `def verify(token):
    aud = os.getenv("AUDIENCE", "")
    return jwt.decode(token, SECRET, algorithms=["HS256"], audience=aud)
`,
			issue: true,
		},
		{
			name:  "non_empty_literal_audience_accepted",
			src:   `def verify(token): return jwt.decode(token, SECRET, algorithms=["HS256"], audience="https://mcp.example")`,
			issue: false,
		},
		{
			name:  "configured_constant_audience_accepted",
			src:   `def verify(token): return jwt.decode(token, SECRET, algorithms=["HS256"], audience=EXPECTED_AUDIENCE)`,
			issue: false,
		},
		{
			name: "configured_env_audience_accepted",
			src: `def verify(token):
    aud = os.environ["AUDIENCE"]
    return jwt.decode(token, SECRET, algorithms=["HS256"], audience=aud)
`,
			issue: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.src + "\n"})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countIssues(r.OAuthConfigIssues, ruleOAuthMissingAudience)
			if tc.issue && got == 0 {
				t.Fatalf("expected missing audience issue, got %+v", r.OAuthConfigIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected missing audience issue: %+v", r.OAuthConfigIssues)
			}
		})
	}
}

func TestPythonTransportAuthQueryToken(t *testing.T) {
	base := `from fastapi import Request
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("query")
app = mcp.streamable_http_app()
`
	for _, tc := range []struct {
		name  string
		src   string
		issue bool
	}{
		{
			name: "query_params_get_in_comparison",
			src: `async def handler(request: Request):
    if request.query_params.get("access_token") != EXPECTED:
        raise ValueError("unauthorized")
`,
			issue: true,
		},
		{
			name: "args_get_into_verifier",
			src: `async def handler(request):
    return verify_token(request.args.get("token"))
`,
			issue: true,
		},
		{
			name: "query_params_subscript_into_local_comparison",
			src: `async def handler(request: Request):
    supplied = request.query_params["bearer"]
    if supplied != EXPECTED:
        return 401
`,
			issue: true,
		},
		{
			name: "api_key_and_auth_keys",
			src: `async def handler(request: Request):
    if request.query_params.get("api_key") != EXPECTED:
        return False
    if request.query_params.get("auth") != EXPECTED:
        return False
`,
			issue: true,
		},
		{
			name: "pagination_next_token_ignored",
			src: `async def handler(request: Request):
    cursor = request.query_params.get("next_token")
    if cursor != EXPECTED:
        return 401
    page = request.query_params.get("cursor")
    return verify_token(page)
`,
		},
		{
			name: "unused_query_token_logging_ignored",
			src: `async def handler(request: Request):
    token = request.query_params.get("token")
    logger.info(token)
`,
		},
		{
			name: "query_token_response_echo_ignored",
			src: `async def handler(request: Request):
    return {"token": request.query_params.get("token")}
`,
		},
		{
			name: "local_args_parameter_not_request_query_ignored",
			src: `def verify_token(args):
    if args.get("token") != EXPECTED:
        return False
`,
		},
		{
			name: "arbitrary_object_args_attribute_ignored",
			src: `def handler(request, model):
    if model.args.get("token") != EXPECTED:
        return False
`,
		},
		{
			name: "aliased_request_query_params_still_detected",
			src: `def handler(request):
    params = request.query_params
    if params["access_token"] != EXPECTED:
        return False
`,
			issue: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countIssues(r.TransportAuthIssues, ruleOAuthQueryToken)
			if tc.issue && got == 0 {
				t.Fatalf("expected query token issue, got %+v", r.TransportAuthIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected query token issue: %+v", r.TransportAuthIssues)
			}
		})
	}
}

func TestPythonTransportAuthFailOpenSecret(t *testing.T) {
	base := `import os
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("fail-open")
app = mcp.streamable_http_app()
`
	for _, tc := range []struct {
		name  string
		body  string
		issue bool
	}{
		{
			name: "early_return_true",
			body: `        secret = os.environ.get("TOKEN", "")
        if not secret:
            return True
`,
			issue: true,
		},
		{
			name: "early_call_next",
			body: `        secret = os.getenv("TOKEN") or ""
        if not secret:
            return await call_next(request)
`,
			issue: true,
		},
		{
			name: "secret_and_mismatch",
			body: `        secret = os.environ.get("TOKEN", "")
        if secret and request.headers.get("authorization") != secret:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
`,
			issue: true,
		},
		{
			name: "fail_closed_or_guard",
			body: `        secret = os.environ.get("TOKEN", "")
        if not secret or request.headers.get("authorization") != secret:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
`,
		},
		{
			name: "preceding_raise_guard",
			body: `        secret = os.getenv("TOKEN")
        if not secret:
            raise RuntimeError("TOKEN required")
        if request.headers.get("authorization") != secret:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
`,
		},
		{
			name: "subscript_env_no_empty_fallback",
			body: `        secret = os.environ["TOKEN"]
        if not secret:
            return True
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := base + `class Gate(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
` + tc.body + `        return await call_next(request)
`
			r := extract(t, map[string]string{"server.py": src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countIssues(r.TransportAuthIssues, ruleAuthFailOpenSecret)
			if tc.issue && got == 0 {
				t.Fatalf("expected fail-open secret issue, got %+v", r.TransportAuthIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected fail-open secret issue: %+v", r.TransportAuthIssues)
			}
			if hasIssue(r.TransportAuthIssues, ruleAuthFailOpenSecret) {
				for _, issue := range r.TransportAuthIssues {
					if issue.RequiresOAuthScope {
						t.Fatalf("transport auth issue must not require oauth scope: %+v", issue)
					}
				}
			}
		})
	}
}
