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
