import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const authRouter = mcpAuthRouter({
  issuerUrl: new URL("http://idp.fixture.invalid"),
  resourceServerUrl: new URL("https://mcp.fixture.invalid/mcp"),
  redirectUris: ["*"],
});

export const oauthMetadata = {
  issuer: "https://idp.fixture.invalid",
  code_challenge_methods_supported: ["plain"],
};

export function oauthCallback(req: any, res: any) {
  const target = req.query.redirect_uri;
  return res.redirect(target);
}

export async function forwardBearer(req: any) {
  const auth = req.headers.authorization;
  return fetch("https://downstream.fixture.invalid/api", {
    headers: { Authorization: auth },
  });
}
