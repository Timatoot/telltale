import axios from "axios";
import jwt from "jsonwebtoken";

const ALLOWED_REDIRECTS = ["https://app.example.com/callback"];

export function vulnRedirectQuery(req: any, res: any) {
  const target = req.query.redirect_uri;
  // ruleid: oauth-open-redirect
  return res.redirect(target);
}

export function vulnRedirectDestructure(req: any, res: any) {
  const { callback } = req.query;
  // ruleid: oauth-open-redirect
  return res.redirect(302, callback);
}

export function vulnRedirectHeader(req: any, res: any) {
  const next = req.query.next;
  // ruleid: oauth-open-redirect
  res.setHeader("Location", next);
  res.end();
}

export function safeRedirectAllowlist(req: any, res: any, client: any) {
  const target = req.query.redirect_uri;
  if (!client.redirect_uris.includes(target)) {
    return res.status(400).send("invalid");
  }
  // ok: oauth-open-redirect
  return res.redirect(target);
}

export function safeRedirectOriginCheck(req: any, res: any) {
  const target = req.query.redirect_uri;
  if (new URL(target).origin !== "https://app.example.com") {
    return res.status(400).send("invalid");
  }
  // ok: oauth-open-redirect
  return res.redirect(target);
}

export function safeRedirectPrefix(req: any, res: any) {
  const target = req.query.return_to;
  if (!target.startsWith("https://app.example.com/")) {
    return res.status(400).send("invalid");
  }
  // ok: oauth-open-redirect
  return res.redirect(target);
}

export async function vulnPassthroughFetch(req: any) {
  const auth = req.headers.authorization;
  return fetch("https://downstream.example.com/api", {
    // ruleid: oauth-token-passthrough
    headers: { Authorization: auth },
  });
}

export async function vulnPassthroughAxios(req: any) {
  const token = req.headers["authorization"];
  const headers = { Authorization: token };
  // ruleid: oauth-token-passthrough
  return axios.get("https://downstream.example.com/api", { headers });
}

export async function vulnPassthroughHono(c: any) {
  const token = c.req.header("Authorization");
  return fetch("https://downstream.example.com/api", {
    // ruleid: oauth-token-passthrough
    headers: { Authorization: token },
  });
}

export async function safeRemintedToken(req: any, secret: string) {
  const _inbound = req.headers.authorization;
  const downstream = jwt.sign({ sub: "svc" }, secret);
  return fetch("https://downstream.example.com/api", {
    // ok: oauth-token-passthrough
    headers: { Authorization: `Bearer ${downstream}` },
  });
}

export async function safeExchangedToken(req: any, exchangeToken: (t: string) => Promise<string>) {
  const inbound = req.headers.authorization;
  const exchanged = await exchangeToken(inbound);
  return axios.get("https://downstream.example.com/api", {
    // ok: oauth-token-passthrough
    headers: { Authorization: `Bearer ${exchanged}` },
  });
}


function unbracedGuard(req: any, res: any) {
  const target = req.query.next;
  if (!ALLOWED_REDIRECTS.includes(target)) return res.status(400).end();
  // ok: oauth-open-redirect
  return res.redirect(target);
}

function optionalGuard(req: any, res: any, enabled: boolean) {
  const target = req.query.next;
  if (enabled && !ALLOWED_REDIRECTS.includes(target)) return res.status(400).end();
  // ruleid: oauth-open-redirect
  return res.redirect(target);
}

function headerConstruction(req: any) {
  const token = req.getHeader("authorization");
  // ruleid: oauth-token-passthrough
  axios.create({ headers: { Authorization: token } });
  // ruleid: oauth-token-passthrough
  new Headers({ Authorization: token });
  // ok: oauth-token-passthrough
  new Headers({ Authorization: "fixture" });
}

function allowlistTernaryHelper(target: string): string | null {
  const allowed = ["https://app.example.com/callback"];
  return allowed.includes(target) ? target : null;
}

function allowlistSetTernaryHelper(target: string): string | undefined {
  const allowed = new Set(["https://app.example.com/callback"]);
  return allowed.has(target) ? target : undefined;
}

function reversedTernaryHelper(target: string): string | null {
  const allowed = ["https://app.example.com/callback"];
  return !allowed.includes(target) ? null : target;
}

function registeredRedirectAllowed(target: string): boolean {
  const allowed = ["https://app.example.com/callback"];
  return allowed.includes(target);
}

function registeredRedirectHas(target: string): boolean {
  const allowed = new Set(["https://app.example.com/callback"]);
  return allowed.has(target);
}

function opaqueRedirectCheck(_target: string): boolean {
  return true;
}

function opaqueIdentityRedirect(target: string): string {
  return target;
}

export function safeRedirectAllowlistWithIntermediate(req: any, res: any) {
  const target = req.query.redirect_uri;
  if (!ALLOWED_REDIRECTS.includes(target)) return res.status(400).end();
  const query = encodeURIComponent("state");
  // ok: oauth-open-redirect
  return res.redirect(`${target}?state=${query}`);
}

export function safeRedirectTernaryHelper(req: any, res: any) {
  const validated = allowlistTernaryHelper(String(req.query.redirect_uri ?? ""));
  if (!validated) return res.status(400).end();
  // ok: oauth-open-redirect
  return res.redirect(validated);
}

export function safeRedirectTernarySetHelper(req: any, res: any) {
  const target = req.query.redirect_uri;
  const validated = allowlistSetTernaryHelper(target);
  if (!validated) return res.status(400).end();
  // ok: oauth-open-redirect
  return res.redirect(validated);
}

export function safeRedirectReversedTernaryHelper(req: any, res: any) {
  const target = req.query.redirect_uri;
  const validated = reversedTernaryHelper(target);
  if (!validated) return res.status(400).end();
  // ok: oauth-open-redirect
  return res.redirect(validated);
}

export function safeRedirectInlineTernary(req: any, res: any) {
  const target = req.query.redirect_uri;
  const allowed = ["https://app.example.com/callback"];
  const validated = allowed.includes(target) ? target : null;
  if (!validated) return res.status(400).end();
  // ok: oauth-open-redirect
  return res.redirect(validated);
}

export function safeRedirectBooleanHelper(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  if (!registeredRedirectAllowed(redirectUri)) return res.status(400).end();
  const query = encodeURIComponent("state");
  // ok: oauth-open-redirect
  return res.redirect(`${redirectUri}?state=${query}`);
}

export function safeRedirectHasHelper(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  if (!registeredRedirectHas(redirectUri)) {
    throw new Error("invalid redirect");
  }
  // ok: oauth-open-redirect
  return res.redirect(redirectUri);
}

export function vulnOpaqueTrueHelper(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  if (!opaqueRedirectCheck(redirectUri)) return res.status(400).end();
  // ruleid: oauth-open-redirect
  return res.redirect(redirectUri);
}

export function vulnOpaqueIdentityHelper(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  const validated = opaqueIdentityRedirect(redirectUri);
  if (!validated) return res.status(400).end();
  // ruleid: oauth-open-redirect
  return res.redirect(validated);
}

export function vulnReassignedAfterGuard(req: any, res: any) {
  let redirectUri = req.query.redirect_uri;
  if (!ALLOWED_REDIRECTS.includes(redirectUri)) return res.status(400).end();
  redirectUri = req.query.redirect_uri;
  // ruleid: oauth-open-redirect
  return res.redirect(redirectUri);
}

export function vulnReassignedAfterHelperGuard(req: any, res: any) {
  let redirectUri = req.query.redirect_uri;
  if (!registeredRedirectAllowed(redirectUri)) return res.status(400).end();
  redirectUri = req.query.redirect_uri;
  // ruleid: oauth-open-redirect
  return res.redirect(redirectUri);
}

export function vulnWrongTernaryBranch(req: any, res: any) {
  const target = req.query.redirect_uri;
  const allowed = ["https://app.example.com/callback"];
  const validated = allowed.includes(req.query.client_id) ? target : null;
  if (!validated) return res.status(400).end();
  // ruleid: oauth-open-redirect
  return res.redirect(validated);
}

export function safeRedirectEncodeURIComponentFixed(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  // ok: oauth-open-redirect
  return res.redirect(`https://idp.example.com/oauth2/authorize?redirect_uri=${encodeURIComponent(redirectUri)}`);
}

export function safeRedirectURLSearchParamsFixed(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  const params = new URLSearchParams({ redirect_uri: redirectUri }).toString();
  // ok: oauth-open-redirect
  return res.redirect(`https://idp.example.com/oauth2/authorize?${params}`);
}

export function vulnRedirectTaintedBaseWithEncodeURIComponent(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  // ruleid: oauth-open-redirect
  return res.redirect(`${redirectUri}?code=${encodeURIComponent("fixture")}`);
}

export function vulnRedirectTaintedBaseWithURLSearchParams(req: any, res: any) {
  const redirectUri = req.query.redirect_uri;
  const params = new URLSearchParams({ code: "fixture" }).toString();
  // ruleid: oauth-open-redirect
  return res.redirect(`${redirectUri}?${params}`);
}
