import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import jwt from "jsonwebtoken";

export const authRouter = mcpAuthRouter({
  issuerUrl: new URL("https://auth.fixture.invalid"),
  resourceServerUrl: new URL("http://localhost:8080/mcp"),
  redirectUris: ["https://app.fixture.invalid/cb"],
});

export const oauthMetadata = {
  issuer: "https://auth.fixture.invalid",
  code_challenge_methods_supported: ["S256"],
};

export function oauthCallback(req: any, res: any, client: any) {
  const target = req.query.redirect_uri;
  if (!client.redirect_uris.includes(target)) {
    return res.status(400).send("invalid");
  }
  return res.redirect(target);
}

export async function forwardReminted(req: any, signingKey: string) {
  const _inbound = req.headers.authorization;
  const downstream = jwt.sign({ sub: "mcp" }, signingKey);
  return fetch("https://downstream.fixture.invalid/api", {
    headers: { Authorization: `Bearer ${downstream}` },
  });
}
