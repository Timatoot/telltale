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
		{
			name: "fp1_multiline_self_audience_kwarg",
			src: `class Verifier:
    def verify(self, token, signing_key):
        decoded = jwt.decode(
            token,
            signing_key.key,
            algorithms=SIGNING_ALGORITHMS,
            audience=self.audience,
        )
        return decoded
`,
		},
		{
			name: "fp2_decode_kwargs_splat_with_audience",
			src: `def verify(token, signing_key, config):
    decode_kwargs = {"algorithms": ["RS256"], "audience": config.expected_audience}
    if config.gateway_identity_issuer:
        decode_kwargs["issuer"] = config.gateway_identity_issuer
    return jwt.decode(token, signing_key.key, **decode_kwargs)
`,
		},
		{
			name: "fp3_verify_aud_false_validated_by_helper_method",
			src: `class Verifier:
    def verify(self, token, key):
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            options={
                "verify_aud": False,
                "verify_exp": False,
                "verify_iss": False,
                "require": [],
            },
        )
        return self._validate_claims(claims)

    def _validate_claims(self, claims: object):
        if claims.get("iss") != self.settings.issuer:
            raise OAuthVerificationError("issuer")
        if claims.get("aud") != self.settings.resource:
            raise OAuthVerificationError("audience")
        return claims
`,
		},
		{
			name: "fp4a_delegating_verify_token_wrapper",
			src: `class WrappingVerifier:
    async def verify_token(self, token: str):
        access_token = await self._wrapped.verify_token(token)
        if access_token is None:
            return None
        return access_token
`,
		},
		{
			name: "fp4b_static_preshared_secret_verify_token",
			src: `import hmac

class StaticVerifier:
    async def verify_token(self, token: str):
        if hmac.compare_digest(token.encode(), self._static_token):
            return AccessToken(token=token)
        return None
`,
		},
		{
			name: "fp5a_internal_oidc_state_cookie_jwt",
			src: `def _verify_oidc_state(state: str, csrf_cookie: str | None) -> dict | None:
    claims = jwt.decode(
        state, _signing_secret(), algorithms=["HS256"], options={"require": ["exp"]}
    )
    return claims
`,
		},
		{
			name: "fp5b_client_id_token_decode_email",
			src: `def get_email(credentials):
    return jwt.decode(
        credentials.id_token, options={"verify_signature": False}
    ).get("email")
`,
		},
		{
			name: "stateless_jwt_function_still_audited",
			src: `def verify_stateless_jwt(token: str):
    return jwt.decode(token, SECRET, algorithms=["HS256"])
`,
			issue: true,
		},
		{
			name: "decode_kwargs_with_verify_aud_false_still_audited",
			src: `def verify(token, signing_key, config):
    decode_kwargs = {"algorithms": ["RS256"], "audience": config.expected_audience, "options": {"verify_aud": False}}
    return jwt.decode(token, signing_key.key, **decode_kwargs)
`,
			issue: true,
		},
		{
			name: "self_claims_aud_does_not_suppress",
			src: `class Verifier:
    def verify(self, token):
        return jwt.decode(token, SECRET, algorithms=["HS256"], audience=self.claims["aud"])
`,
			issue: true,
		},
		{
			name: "helper_with_non_implicit_param_and_derived_local_suppresses",
			src: `class Verifier:
    def verify(self, token, key):
        decoded = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
        return self._check_data(decoded)

    def _check_data(self, data):
        aud = data.get("aud")
        if aud != self.settings.resource:
            raise ValueError("audience")
        return data
`,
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
		{
			name: "magic_link_auth_callback_excluded",
			src: `@app.get("/auth/callback")
async def handle_callback(request: Request):
    raw_token = request.query_params.get("token")
    if not raw_token:
        return render_error_page("This sign-in link is missing its token.")
    token_hash = hash_link_token(raw_token)
    return redeem_pending_link(token_hash)
`,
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

func TestPythonTransportAuthFailOpenSecretPrecision(t *testing.T) {
	base := `import hmac
import os
import requests
from fastapi import Header, HTTPException
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("fail-open-precision")
app = mcp.streamable_http_app()
`
	for _, tc := range []struct {
		name  string
		src   string
		issue bool
	}{
		{
			name: "tp_module_token_authorize_compare_digest",
			src: `TOKEN = os.getenv("SERVICE_TOKEN", "")

def authorize(x_token: str | None = Header(default=None)) -> None:
    supplied = (x_token or "").encode()
    if TOKEN and not hmac.compare_digest(supplied, TOKEN.encode()):
        raise HTTPException(status_code=401, detail="invalid token")
`,
			issue: true,
		},
		{
			name: "fp1_non_auth_env_flag_fail_closed",
			src: `def check_pipe() -> bool:
    if os.getenv("APP_OWNER_PIPE") != "1":
        return False
    return True
`,
		},
		{
			name: "fp2_config_toggle_with_empty_default",
			src: `def should_load_env() -> bool:
    if os.getenv("APP_IGNORE_PROJECT_ENV", "").strip().lower() in ("1", "true", "yes"):
        return False
    return True
`,
		},
		{
			name: "fp3_outbound_http_status_check",
			src: `def send_event(payload):
    url = os.getenv("GATEWAY_URL", "")
    res = requests.post(url, json=payload, timeout=30)
    if res.status_code != 200:
        raise RuntimeError(f"API error {res.status_code}: {res.text}")
`,
		},
		{
			name: "fp4_filesystem_root_confinement",
			src: `_ALLOWED_ROOT = os.getenv("ALLOWED_ROOT", "")

def resolve_path(path: str) -> str:
    root = os.path.realpath(_ALLOWED_ROOT) if _ALLOWED_ROOT else os.path.realpath(os.getcwd())
    resolved = os.path.realpath(path)
    if root != os.sep and not (resolved == root or resolved.startswith(root + os.sep)):
        raise ValueError(f'Path "{path}" outside root "{root}"')
    return resolved
`,
		},
		{
			name: "fp5_cli_partial_s3_credentials_system_exit",
			src: `def configure_cache():
    access = os.environ.get("CACHE_S3_ACCESS_KEY", "")
    secret = os.environ.get("CACHE_S3_SECRET_KEY", "")
    if bool(access) != bool(secret):
        raise SystemExit("partial credentials forbidden")
`,
		},
		{
			name: "fp6_client_side_response_field_comparison",
			src: `class GatewayReadError(Exception):
    pass

def read_gateway(identity: str):
    token = os.getenv("API_TOKEN", "")
    response = requests.get("https://gw.example", headers={"Authorization": token}).json()
    status = response.get("status")
    if status == "context_changed" or response.get("identity") != identity:
        raise GatewayReadError("context changed")
`,
		},
		{
			name: "tp_derived_expected_bytes_still_fires",
			src: `TOKEN = os.getenv("SERVICE_TOKEN", "")

def authorize(x_token: str | None = Header(default=None)) -> None:
    expected = TOKEN.encode()
    supplied = (x_token or "").encode()
    if TOKEN and not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="invalid token")
`,
			issue: true,
		},
		{
			name: "fail_closed_nested_if_else_rejects_clean",
			src: `TOKEN = os.getenv("SERVICE_TOKEN", "")

def authorize(x_token: str | None = Header(default=None)) -> None:
    if TOKEN:
        if x_token != TOKEN:
            raise HTTPException(status_code=401, detail="invalid token")
    else:
        raise HTTPException(status_code=401, detail="token not configured")
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extract(t, map[string]string{"server.py": base + tc.src})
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
		})
	}
}
