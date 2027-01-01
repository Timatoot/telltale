package typescript_test

import (
	"testing"
)

const tsOAuthCookieBase = `import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.post("/mcp", async (req: any, res: any) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`

func TestTSOAuthConsentCookieHygiene(t *testing.T) {
	for _, tc := range []struct {
		name   string
		src    string
		issues int
	}{
		{
			name: "weak_missing_host",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.cookie("oauth_state", "value", { secure: true, httpOnly: true, sameSite: "lax" });
});
`,
			issues: 1,
		},
		{
			name: "weak_missing_secure",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { httpOnly: true, sameSite: "strict" });
});
`,
			issues: 1,
		},
		{
			name: "weak_missing_httponly",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, sameSite: "lax" });
});
`,
			issues: 1,
		},
		{
			name: "weak_missing_samesite",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, httpOnly: true });
});
`,
			issues: 1,
		},
		{
			name: "weak_samesite_none",
			src: `app.get("/consent", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, httpOnly: true, sameSite: "none" });
});
`,
			issues: 1,
		},
		{
			name: "hardened_host_cookie_clean",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, httpOnly: true, sameSite: "strict" });
});
`,
		},
		{
			name: "unrelated_route_clean",
			src: `app.get("/login", (req: any, res: any) => {
  res.cookie("session", "value", { secure: false });
});
`,
		},
		{
			name: "named_consent_handler",
			src: `function consentHandler(req: any, res: any) {
  res.cookie("oauth_state", "value", { secure: true, httpOnly: true, sameSite: "lax" });
}
app.post("/consent", consentHandler);
`,
			issues: 1,
		},
		{
			name: "weak_set_cookie_header",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.setHeader("Set-Cookie", "oauth_state=value; Path=/; Secure; HttpOnly; SameSite=Lax");
});
`,
			issues: 1,
		},
		{
			name: "hardened_set_cookie_header",
			src: `app.get("/consent", (req: any, res: any) => {
  const state = requestState();
  res.setHeader("Set-Cookie", ` + "`__Host-oauth_state=${state}; Path=/; Secure; HttpOnly; SameSite=Strict`" + `);
});
`,
		},
		{
			name: "weak_header_method",
			src: `app.get("/consent", (req: any, res: any) => {
  res.header("Set-Cookie", "oauth_state=value; Secure; HttpOnly; SameSite=Strict");
});
`,
			issues: 1,
		},
		{
			name: "weak_set_cookie_header_assignment",
			src: `app.get("/authorize", (req: any, res: any) => {
  res.headers["Set-Cookie"] = "oauth_state=value; Path=/; Secure; HttpOnly; SameSite=Lax";
});
`,
			issues: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractSource(t, "server.ts", tsOAuthCookieBase+tc.src)
			if got := countTSIssues(r.OAuthConfigIssues, "TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK"); got != tc.issues {
				t.Fatalf("cookie issues = %d, want %d: %+v", got, tc.issues, r.OAuthConfigIssues)
			}
		})
	}
}
