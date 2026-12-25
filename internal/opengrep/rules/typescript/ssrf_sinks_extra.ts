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
