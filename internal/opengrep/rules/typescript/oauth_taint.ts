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
