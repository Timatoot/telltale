import axios from "axios";
import got from "got";
import * as undici from "undici";

const requestAlias = undici.request;
const axiosClient = axios.create({ baseURL: "https://api.example.com" });

export async function fetchViaAxiosCall(destination: string) {
  // ruleid: ssrf-url-sinks-extra
  return axiosClient({ url: destination, method: "get" });
}

export function createGotUnsafe(prefix: string) {
  // ruleid: ssrf-url-sinks-extra
  return got.extend({ prefixUrl: prefix });
}

export async function fetchViaUndiciAlias(url: string) {
  // ruleid: ssrf-url-sinks-extra
  return requestAlias(url, { method: "GET" });
}

export async function fetchViaAxiosRelativeSafe(id: string) {
  const safeClient = axios.create({ baseURL: "https://api.example.com" });
  // ok: ssrf-url-sinks-extra
  return safeClient.request({ url: `/v1/items/${id}`, method: "get" });
}

export async function fetchViaUndiciFixedHost(id: string) {
  // ok: ssrf-url-sinks-extra
  return requestAlias(`https://api.example.com/v1/items/${id}`, { method: "GET" });
}

const fixedPartsBase = "https://api.example.com";

export async function fetchWithUrlPartsSafe(path: string) {
  const { pathname, search } = new URL(path, "http://mock/");
  // ok: ssrf-url-sinks-extra
  await axiosClient({ url: `${fixedPartsBase}${pathname}${search}` });
  // ok: ssrf-url-sinks-extra
  await axiosClient({ url: fixedPartsBase + pathname + search });
  const parsed = new URL(path, "http://mock/");
  // ok: ssrf-url-sinks-extra
  await axiosClient({ url: `${fixedPartsBase}${parsed.pathname}${parsed.search}` });
}

export async function fetchWithUrlPartsUnsafe(path: string) {
  const { href } = new URL(path, "http://mock/");
  // ruleid: ssrf-url-sinks-extra
  await axiosClient({ url: href });
  // ruleid: ssrf-url-sinks-extra
  await axiosClient({ url: `${fixedPartsBase}${href}` });
  const parsed = new URL(path, "http://mock/");
  // ruleid: ssrf-url-sinks-extra
  await axiosClient({ url: parsed.origin });
}

export async function fetchWithAttackerBase(path: string, base: string) {
  const { pathname, search } = new URL(path, base);
  // ruleid: ssrf-url-sinks-extra
  await axiosClient({ url: `${fixedPartsBase}${pathname}${search}` });
}

export async function fetchWithStandalonePathnameBypass(path: string) {
  const parsed = new URL(path, "http://mock/");
  // ruleid: ssrf-url-sinks-extra
  await axiosClient({ url: parsed.pathname });
  const { pathname: target } = new URL(path, "http://mock/");
  const cb = (target: string) => {
    // ruleid: ssrf-url-sinks-extra
    return axiosClient({ url: `${fixedPartsBase}${target}` });
  };
  return cb;
}

import * as net from "node:net";
import * as dns from "node:dns/promises";

declare const db: any;

export async function fetchSafeSelectRow(id: string) {
  const row = await db.query("SELECT endpoint FROM webhooks WHERE id = $1", [id]);
  // ok: ssrf-url-sinks-extra
  return requestAlias(row.endpoint, { method: "GET" });
}

const blockedDual = new net.BlockList();
blockedDual.addSubnet("127.0.0.0", 8);
blockedDual.addSubnet("10.0.0.0", 8);
blockedDual.addSubnet("172.16.0.0", 12);
blockedDual.addSubnet("192.168.0.0", 16);
blockedDual.addSubnet("169.254.0.0", 16);
blockedDual.addSubnet("0.0.0.0", 8);
blockedDual.addAddress("::1", "ipv6");
blockedDual.addAddress("::", "ipv6");
blockedDual.addSubnet("fc00::", 7, "ipv6");
blockedDual.addSubnet("fe80::", 10, "ipv6");

export async function fetchSafeBlockListNoRedirect(target: string) {
  const parsed = new URL(target);
  const { address, family } = await dns.lookup(parsed.hostname);
  if (blockedDual.check(address, family === 6 ? "ipv6" : "ipv4")) {
    throw new Error("blocked");
  }
  // ok: ssrf-url-sinks-extra
  return requestAlias(target, { method: "GET", maxRedirections: 0 });
}

export async function fetchUnsafeBlockListWithRedirects(target: string) {
  const parsed = new URL(target);
  const { address, family } = await dns.lookup(parsed.hostname);
  if (blockedDual.check(address, family === 6 ? "ipv6" : "ipv4")) {
    throw new Error("blocked");
  }
  // ruleid: ssrf-url-sinks-extra
  return axiosClient({ url: target, method: "get" });
}
