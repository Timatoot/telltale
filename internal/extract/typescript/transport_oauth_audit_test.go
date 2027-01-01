package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func countTSIssues(issues []model.OAuthIssue, ruleID string) int {
	count := 0
	for _, issue := range issues {
		if issue.RuleID == ruleID {
			count++
		}
	}
	return count
}

const tsAuditBase = `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.post("/mcp", async (req: any, res: any) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`

func TestTSOAuthMissingAudience(t *testing.T) {
	for _, tc := range []struct {
		name  string
		src   string
		count int
	}{
		{
			name: "jwt_verify_missing_audience",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET);
}
`,
			count: 1,
		},
		{
			name: "jwt_verify_options_without_audience",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { algorithms: ["RS256"] });
}
`,
			count: 1,
		},
		{
			name: "jwt_verify_options_with_audience",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { audience: EXPECTED_AUDIENCE });
}
`,
			count: 0,
		},
		{
			name: "jwt_decode_missing_audience",
			src: `import jwt from "jsonwebtoken";
export function inspect(token: string) {
  return jwt.decode(token);
}
`,
			count: 1,
		},
		{
			name: "jose_jwt_verify_missing_audience",
			src: `import * as jose from "jose";
export async function verify(token: string) {
  return jose.jwtVerify(token, KEY, { algorithms: ["RS256"] });
}
`,
			count: 1,
		},
		{
			name: "jose_jwt_verify_with_audience",
			src: `import * as jose from "jose";
export async function verify(token: string) {
  return jose.jwtVerify(token, KEY, { audience: EXPECTED_AUDIENCE });
}
`,
			count: 0,
		},
		{
			name: "jwt_verify_manual_aud_check",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  const payload = jwt.verify(token, SECRET);
  if ((payload as any).aud !== EXPECTED_AUDIENCE) throw new Error("bad audience");
  return payload;
}
`,
			count: 0,
		},
		{
			name: "jwt_verify_resource_check",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  const auth = jwt.verify(token, SECRET);
  if (auth.resource !== EXPECTED_RESOURCE) throw new Error("bad resource");
  return auth;
}
`,
			count: 0,
		},
		{
			name: "require_bearer_auth_missing_expected_resource",
			src: `import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
const verifier = { verifyAccessToken: async (token: string) => ({ token }) };
app.use("/mcp", requireBearerAuth({ verifier }));
`,
			count: 2,
		},
		{
			name: "aliased_require_bearer_auth_missing_expected_resource",
			src: `import { requireBearerAuth as bearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
const verifier = { verifyAccessToken: async (token: string) => ({ token }) };
app.use("/mcp", bearerAuth({ verifier }));
`,
			count: 2,
		},
		{
			name: "require_bearer_auth_with_expected_resource",
			src: `import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const claims = await verifyToken(token);
    if (claims.resource !== RESOURCE_URL) throw new Error("bad resource");
    return { token, resource: claims.resource, scopes: [] };
  },
};
app.use("/mcp", requireBearerAuth({ verifier, expectedResource: RESOURCE_URL }));
`,
			count: 0,
		},
		{
			name: "require_bearer_auth_with_resource_metadata_url",
			src: `import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const claims = await verifyToken(token);
    if (claims.resource !== RESOURCE_URL) throw new Error("bad resource");
    return { token, resource: claims.resource, scopes: [] };
  },
};
app.use("/mcp", requireBearerAuth({ verifier, resourceMetadataUrl: RESOURCE_METADATA_URL }));
`,
			count: 0,
		},
		{
			name: "require_bearer_auth_verifier_checks_resource",
			src: `import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const claims = await verifyToken(token);
    if (claims.resource !== RESOURCE_URL) throw new Error("bad resource");
    return { token, resource: claims.resource, scopes: [] };
  },
};
app.use("/mcp", requireBearerAuth({ verifier }));
`,
			count: 0,
		},
		{
			name: "unrelated_external_require_bearer_auth_ignored",
			src: `import { requireBearerAuth } from "unrelated-auth-helper";
app.use("/mcp", requireBearerAuth({}));
`,
			count: 0,
		},
		{
			name: "verify_bearer_token_missing_resource",
			src: `export function auth(req: any) {
  return verifyBearerToken(req.headers.authorization, SECRET);
}
`,
			count: 1,
		},
		{
			name: "verify_bearer_token_with_expected_resource",
			src: `export function auth(req: any) {
  return verifyBearerToken(req.headers.authorization, { expectedResource: RESOURCE_URL });
}
`,
			count: 0,
		},
		{
			name: "verify_access_token_manual_missing_check",
			src: `const verifier = {
  verifyAccessToken: async (token: string) => ({ token, scopes: [] }),
};
export default verifier;
`,
			count: 1,
		},
		{
			name: "verify_access_token_jwt_missing_audience_single_finding",
			src: `import { jwtVerify } from "jose";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const { payload } = await jwtVerify(token, KEY, { issuer: ISSUER });
    return { token, clientId: payload.sub, scopes: [] };
  },
};
export default verifier;
`,
			count: 1,
		},
		{
			name: "verify_access_token_jwt_with_audience",
			src: `import { jwtVerify } from "jose";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const { payload } = await jwtVerify(token, KEY, { audience: EXPECTED_AUDIENCE });
    return { token, clientId: payload.sub, scopes: [] };
  },
};
export default verifier;
`,
			count: 0,
		},
		{
			name: "verify_access_token_with_introspection",
			src: `const verifier = {
  verifyAccessToken: async (token: string) => {
    const info = await introspectToken(token);
    if (!info.active || info.aud !== AUDIENCE) throw new Error("invalid token");
    return { token, clientId: info.client_id, scopes: [] };
  },
};
export default verifier;
`,
			count: 0,
		},
		{
			name: "verify_access_token_active_only_introspection_with_client_id_return",
			src: `const verifier = {
  verifyAccessToken: async (token: string) => {
    const info = await introspectToken(token);
    if (!info.active) throw new Error("inactive");
    return { token, clientId: info.clientId, scopes: [] };
  },
};
export default verifier;
`,
			count: 1,
		},
		{
			name: "jwt_verify_boolean_audience_option",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { audience: true });
}
`,
			count: 1,
		},
		{
			name: "jwt_verify_numeric_audience_option",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { audience: 1 });
}
`,
			count: 1,
		},
		{
			name: "jwt_verify_empty_string_audience_option",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { audience: "" });
}
`,
			count: 1,
		},
		{
			name: "jose_jwt_verify_dynamic_audience_option",
			src: `import * as jose from "jose";
export async function verify(token: string) {
  return jose.jwtVerify(token, KEY, { audience: getAudience() });
}
`,
			count: 1,
		},
		{
			name: "jwt_verify_configured_string_audience_option",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  return jwt.verify(token, SECRET, { audience: "https://mcp.example" });
}
`,
			count: 0,
		},
		{
			name: "verify_access_token_unresolved_jwt_options_identifier",
			src: `import jwt from "jsonwebtoken";
const verifier = {
  verifyAccessToken: async (token: string) => jwt.verify(token, SECRET, importedOpts),
};
export default verifier;
`,
			count: 1,
		},
		{
			name: "jwt_verify_unrelated_local_aud_variable_does_not_suppress",
			src: `import jwt from "jsonwebtoken";
export function verify(token: string) {
  const aud = 1;
  if (aud === 1) return true;
  return jwt.verify(token, SECRET);
}
`,
			count: 1,
		},
		{
			name: "fp6_jose_jwt_verify_conditional_spread_audience",
			src: `import { jwtVerify, type JWTVerifyGetKey } from "jose";
const verifier = {
  verifyAccessToken: async (token: string) => {
    const { payload } = await jwtVerify(token, key as JWTVerifyGetKey, {
      issuer: options.issuer,
      ...(configuredAudience !== undefined && {
        audience: configuredAudience,
      }),
    });
    return { token, clientId: String(payload.sub), scopes: [] };
  },
};
export default verifier;
`,
			count: 0,
		},
		{
			name: "fp6_standalone_jwt_verify_conditional_spread_audience",
			src: `import { jwtVerify, type JWTVerifyGetKey } from "jose";
export async function verify(token: string, options: any, configuredAudience?: string) {
  const { payload } = await jwtVerify(token, key as JWTVerifyGetKey, {
    issuer: options.issuer,
    ...(configuredAudience !== undefined && {
      audience: configuredAudience,
    }),
  });
  return payload;
}
`,
			count: 0,
		},
		{
			name: "delegating_verify_access_token_wrapper_clean",
			src: `const verifier = {
  verifyAccessToken: async (token: string) => {
    const info = await wrapped.verifyAccessToken(token);
    return info;
  },
};
export default verifier;
`,
			count: 0,
		},
		{
			name: "static_secret_timing_safe_equal_verify_access_token_clean",
			src: `import { timingSafeEqual } from "node:crypto";
const verifier = {
  verifyAccessToken: async (token: string) => {
    if (timingSafeEqual(Buffer.from(token), staticSecretBuf)) {
      return { token, clientId: "static", scopes: [] };
    }
    throw new Error("unauthorized");
  },
};
export default verifier;
`,
			count: 0,
		},
		{
			name: "this_claims_aud_does_not_suppress",
			src: `import jwt from "jsonwebtoken";
class Verifier {
  claims: any;
  verify(token: string) {
    return jwt.verify(token, SECRET, { audience: this.claims.aud });
  }
}
export default Verifier;
`,
			count: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": tsAuditBase + tc.src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countTSIssues(r.OAuthConfigIssues, "TRANSPORT-OAUTH-MISSING-AUDIENCE")
			if got != tc.count {
				t.Fatalf("missing audience issues = %d, want %d: %+v", got, tc.count, r.OAuthConfigIssues)
			}
			for _, issue := range r.OAuthConfigIssues {
				if issue.RuleID == "TRANSPORT-OAUTH-MISSING-AUDIENCE" && !issue.RequiresOAuthScope {
					t.Fatalf("missing audience issue must require oauth scope: %+v", issue)
				}
			}
		})
	}
}

func TestTSTransportAuthQueryToken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		src   string
		issue bool
	}{
		{
			name: "req_query_member_comparison",
			src: `export function auth(req: any) {
  if (req.query.access_token !== EXPECTED) return false;
  return true;
}
`,
			issue: true,
		},
		{
			name: "request_query_subscript_binding_verifier",
			src: `export function auth(request: any) {
  const token = request.query["token"];
  return verifyToken(token);
}
`,
			issue: true,
		},
		{
			name: "search_params_get_bearer_verifier",
			src: `export function auth(url: URL) {
  const supplied = url.searchParams.get("bearer");
  return verifyToken(supplied);
}
`,
			issue: true,
		},
		{
			name: "hono_c_req_query_api_key",
			src: `export function auth(c: any) {
  return verifyApiKey(c.req.query("api_key"));
}
`,
			issue: true,
		},
		{
			name: "header_assignment_from_query_token",
			src: `export function relay(req: any) {
  const token = req.query.jwt;
  fetch(URL, { headers: { Authorization: "Bearer " + token } });
}
`,
			issue: true,
		},
		{
			name: "pagination_keys_ignored",
			src: `export function page(req: any, url: URL) {
  const next = req.query.next_token;
  if (next !== EXPECTED) return false;
  const cursor = url.searchParams.get("cursor");
  const pageToken = url.searchParams.get("page_token");
  return verifyToken(cursor) || verifyToken(pageToken);
}
`,
		},
		{
			name: "token_logged_only",
			src: `export function log(req: any) {
  const token = req.query.token;
  console.log(token);
}
`,
		},
		{
			name: "magic_link_auth_callback_excluded",
			src: `// GET /auth/callback
async function handleCallback(request: Request, env: any): Promise<Response> {
  const rawToken = new URL(request.url).searchParams.get('token');
  if (!rawToken) return renderErrorPage('This sign-in link is missing its token.');

  const tokenHash = await hashLinkToken(rawToken);
  const key = pendingLinkKey(tokenHash);
  return env.KV.get(key);
}
`,
		},
		{
			name: "express_auth_callback_route_excluded",
			src: `app.get("/auth/callback", async (req: any, res: any) => {
  const rawToken = req.query.token;
  if (!rawToken) return res.status(400).send("missing");
  const tokenHash = await hashLinkToken(rawToken);
  return res.json({ ok: Boolean(tokenHash) });
});
`,
		},
		{
			name: "fetch_router_else_if_mcp_route_still_detected",
			src: `export async function fetchHandler(request: Request) {
  const url = new URL(request.url);
  if (url.pathname === "/auth/callback") {
    const rawToken = url.searchParams.get("token");
    if (!rawToken) return new Response("This sign-in link is missing its token.", { status: 400 });
    return redeem(await hashLinkToken(rawToken));
  } else if (url.pathname === "/mcp") {
    const accessToken = url.searchParams.get("access_token");
    if (accessToken !== EXPECTED) return new Response("unauthorized", { status: 401 });
    return new Response("ok");
  }
  return new Response("not found", { status: 404 });
}
`,
			issue: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"server.ts": tsAuditBase + tc.src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countTSIssues(r.TransportAuthIssues, "TRANSPORT-OAUTH-QUERY-TOKEN")
			if tc.issue && got == 0 {
				t.Fatalf("expected query token issue, got %+v", r.TransportAuthIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected query token issue: %+v", r.TransportAuthIssues)
			}
		})
	}
}

func TestTSTransportAuthFailOpenSecret(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		issue bool
	}{
		{
			name: "early_return_true",
			body: `  const secret = process.env.SECRET ?? "";
  if (!secret) return true;
  return req.headers.authorization === secret;
`,
			issue: true,
		},
		{
			name: "early_next",
			body: `  const secret = process.env.SECRET || "";
  if (!secret) return next();
  return req.headers.authorization === secret;
`,
			issue: true,
		},
		{
			name: "secret_and_mismatch",
			body: `  const secret = process.env.SECRET ?? "";
  if (secret && req.headers.authorization !== secret) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  return next();
`,
			issue: true,
		},
		{
			name: "fail_closed_early_reject",
			body: `  const secret = process.env.SECRET ?? "";
  if (!secret) return res.status(401).end();
  return next();
`,
		},
		{
			name: "fail_closed_or_guard",
			body: `  const secret = process.env.SECRET ?? "";
  if (!secret || req.headers.authorization !== secret) {
    res.status(401).end();
    return;
  }
  return next();
`,
		},
		{
			name: "preceding_throw_guard",
			body: `  const secret = process.env.SECRET ?? "";
  if (!secret) throw new Error("SECRET required");
  if (req.headers.authorization !== secret) return res.status(401).end();
  return next();
`,
		},
		{
			name: "no_empty_fallback",
			body: `  const secret = process.env.SECRET;
  if (!secret) return true;
  return next();
`,
		},
		{
			name: "non_auth_env_toggle_clean",
			body: `  const flag = process.env.APP_OWNER_PIPE ?? "";
  if (flag !== "1") return false;
  return next();
`,
		},
		{
			name: "fail_closed_nested_if_else_rejects_clean",
			body: `  const secret = process.env.SECRET ?? "";
  if (secret) {
    if (req.headers.authorization !== secret) {
      return res.status(401).end();
    }
  } else {
    return res.status(401).end();
  }
  return next();
`,
		},
		{
			name: "derived_trimmed_secret_still_fires",
			body: `  const secret = process.env.SECRET ?? "";
  const expected = secret.trim();
  if (secret && req.headers.authorization !== expected) {
    return res.status(401).end();
  }
  return next();
`,
			issue: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tsAuditBase + `export function middleware(req: any, res: any, next: any) {
` + tc.body + `}
`
			r := scan(t, map[string]string{"server.ts": src})
			if len(r.ParseErrors) != 0 {
				t.Fatalf("parse errors: %+v", r.ParseErrors)
			}
			got := countTSIssues(r.TransportAuthIssues, "TRANSPORT-AUTH-FAIL-OPEN-SECRET")
			if tc.issue && got == 0 {
				t.Fatalf("expected fail-open secret issue, got %+v", r.TransportAuthIssues)
			}
			if !tc.issue && got != 0 {
				t.Fatalf("unexpected fail-open secret issue: %+v", r.TransportAuthIssues)
			}
		})
	}
}
