import axios from "axios";
import got from "got";
import ky from "ky";
import nodeFetch from "node-fetch";
import { ofetch, $fetch } from "ofetch";
import superagent from "superagent";
import { request as send } from "undici";
import * as undici from "undici";
import http from "node:http";
import * as https from "https";
import * as http2 from "node:http2";
import * as dns from "node:dns/promises";
import * as net from "node:net";
import { isIP } from "node:net";
import ip from "ip";
import ipaddr from "ipaddr.js";
import { chromium } from "playwright";

const apiClient = axios.create({ baseURL: "https://fixture.invalid" });
const safeAxios = axios.create({ maxRedirects: 0 });

async function clients(value: string) {
    // ruleid: ssrf-url
    fetch(value);
    // ruleid: ssrf-url
    fetch(new Request(value));
    // ruleid: ssrf-url
    nodeFetch(value);
    // ruleid: ssrf-url
    axios.get(value);
    // ruleid: ssrf-url
    apiClient.get(value);
    // ruleid: ssrf-url
    apiClient(value);
    // ruleid: ssrf-url
    apiClient({ url: value });
    // ruleid: ssrf-url
    got(value);
    // ruleid: ssrf-url
    ky(value);
    // ruleid: ssrf-url
    ky.get(value);
    // ruleid: ssrf-url
    superagent.get(value);
    // ruleid: ssrf-url
    ofetch(value);
    // ruleid: ssrf-url
    $fetch(value);
    // ruleid: ssrf-url
    send(value);
    // ruleid: ssrf-url
    http.get({ hostname: value, path: "/" });
    // ruleid: ssrf-url
    https.request(`https://${value}/items`);
    // ruleid: ssrf-url
    http2.connect(value);
    const browser = await chromium.launch();
    const page = await browser.newPage();
    // ruleid: ssrf-url
    await page.goto(value);
    // ruleid: ssrf-url
    axios({ method: "GET", url: value });
    // ruleid: ssrf-url
    fetch("https://fixture.invalid" + value);
    // ok: ssrf-url
    fetch("https://fixture.invalid/" + value);
    // ok: ssrf-url
    axios.get(`https://fixture.invalid?q=${value}`);
    // ok: ssrf-url
    http.request({ hostname: "fixture.invalid", path: value });
    // ok: ssrf-url
    fetch("https://fixture.invalid/", { body: value });
    // ok: ssrf-url
    other.get(value);
}

const allowed = ["fixture.invalid"];
function guarded(value: string, other: string) {
    const parsed = new URL(value);
    if (!allowed.includes(parsed.hostname)) return;
    // ok: ssrf-url
    fetch(parsed);
    // ruleid: ssrf-url
    fetch(other);
}
async function incompleteBareIP(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ip.isPrivate(address)) throw new Error();
    // ruleid: ssrf-url
    fetch(parsed);
}
async function schemeOnlyGuard(value: string) {
    if (!value.startsWith("https://")) return;
    // ruleid: ssrf-url
    fetch(value);
}
async function suffixOnlyGuard(value: string) {
    const parsed = new URL(value);
    if (!parsed.hostname.endsWith("example.com")) return;
    // ruleid: ssrf-url
    fetch(parsed);
}
async function guardedIPAddrManualRedirect(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    fetch(parsed, { redirect: "manual" });
}
async function guardedIPAddrNewRequestManual(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    fetch(new Request(parsed, { redirect: "manual" }));
}
async function guardedIPAddrAliasedUndici(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    send(parsed);
}
async function guardedIPAddrSafeAxios(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    safeAxios.get(value);
}
async function guardedIPAddrSafeAxiosOverride(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    safeAxios.get(value, { maxRedirects: 3 });
}
async function guardedIPAddrDefaultRedirect(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    fetch(parsed);
}
async function guardedIPAddrUndiciDefault(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.parse(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    undici.request(parsed);
}
async function guardedIPAddrUndiciExplicitZero(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.parse(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    undici.request(parsed, { maxRedirections: 0 });
}
async function guardedIPAddrUndiciRedirects(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.parse(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    undici.request(parsed, { maxRedirections: 3 });
}
async function guardedIPAddrAxiosRequestDefault(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.parse(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    axios.request({ url: value });
}
async function incomplete(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (!isIP(address)) return;
    // ruleid: ssrf-url
    fetch(parsed);
}

function hostOptions(value: string) {
    const opts = { hostname: "fixture.invalid", path: value };
    // ok: ssrf-url
    http.get(opts);
    const withMethod = { hostname: "fixture.invalid", method: "GET", path: value };
    // ok: ssrf-url
    http.get(withMethod);
    const dynamic = { hostname: value, path: "/" };
    // ruleid: ssrf-url
    http.get(dynamic);
    const hostOverride = { hostname: "fixture.invalid", host: value, path: "/" };
    // ruleid: ssrf-url
    http.get(hostOverride);
    const unixSocket = { hostname: "fixture.invalid", socketPath: value, path: "/" };
    // ruleid: ssrf-url
    http.get(unixSocket);
    // ruleid: ssrf-url
    http.get("https://fixture.invalid/", { hostname: value });
}
function dynamicAllowlist(value: string, names: string[]) {
    const parsed = new URL(value);
    if (!names.includes(parsed.hostname)) return;
    // ruleid: ssrf-url
    fetch(parsed);
}
function mutableAllowlist(value: string) {
    const names = ["fixture.invalid"];
    const parsed = new URL(value);
    names.push(parsed.hostname);
    if (!names.includes(parsed.hostname)) return;
    // ruleid: ssrf-url
    fetch(parsed);
}
function preMutatedAllowlist(value: string) {
    const names = ["fixture.invalid"];
    names.push("other.invalid");
    const parsed = new URL(value);
    if (!names.includes(parsed.hostname)) return;
    // ruleid: ssrf-url
    fetch(parsed);
}

function inlineAllowed(value: string) {
    const parsed = new URL(value);
    if (!["fixture.invalid"].includes(parsed.hostname)) throw new Error();
    // ok: ssrf-url
    fetch(value);
}
function differentOptions(value: string) {
    const options = { hostname: "fixture.invalid", path: "/", url: value };
    // ruleid: ssrf-url
    axios(options);
}

const blocked = new net.BlockList();
blocked.addSubnet("127.0.0.0", 8);
blocked.addSubnet("10.0.0.0", 8);
blocked.addSubnet("172.16.0.0", 12);
blocked.addSubnet("192.168.0.0", 16);
blocked.addSubnet("169.254.0.0", 16);
blocked.addSubnet("0.0.0.0", 8);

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

const blockedMissingUnspec = new net.BlockList();
blockedMissingUnspec.addSubnet("127.0.0.0", 8);
blockedMissingUnspec.addSubnet("10.0.0.0", 8);
blockedMissingUnspec.addSubnet("172.16.0.0", 12);
blockedMissingUnspec.addSubnet("192.168.0.0", 16);
blockedMissingUnspec.addSubnet("169.254.0.0", 16);

async function blockedIPv4(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (blocked.check(address)) throw new Error();
    // ok: ssrf-url
    return http.get({ hostname: address });
}
async function blockedIPv4WrongFamilyArg(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (blocked.check(address, "ipv6")) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed, { redirect: "manual" });
}
async function blockedMissingUnspecV4(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (blockedMissingUnspec.check(address)) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed, { redirect: "manual" });
}
async function blockedDualStackManual(value: string) {
    const parsed = new URL(value);
    const { address, family } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address, family === 6 ? "ipv6" : "ipv4")) throw new Error();
    // ok: ssrf-url
    return fetch(parsed, { redirect: "error" });
}
async function blockedDualStackSingleArgBypass(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address)) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed, { redirect: "error" });
}
async function blockedDualStackHardcodedV4Bypass(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address, "ipv4")) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed, { redirect: "error" });
}
async function blockedDualStackDefaultFollow(value: string) {
    const parsed = new URL(value);
    const { address, family } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address, family === 6 ? "ipv6" : "ipv4")) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed);
}
async function blockedIPv4MissingIPv6OnDualLookup(value: string) {
    const parsed = new URL(value);
    const { address, family } = await dns.lookup(parsed.hostname);
    if (blocked.check(address, family === 6 ? "ipv6" : "ipv4")) throw new Error();
    // ruleid: ssrf-url
    return fetch(parsed, { redirect: "manual" });
}
async function emptyBlockList(value: string) {
    const empty = new net.BlockList();
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (empty.check(address)) throw new Error();
    // ruleid: ssrf-url
    return http.get({ hostname: address });
}

function singleHost(value: string, other: string) {
    const parsed = new URL(value);
    if (parsed.hostname !== "127.0.0.1") throw new Error();
    // ok: ssrf-url
    fetch(value);
    // ruleid: ssrf-url
    fetch(other);
}
function singleHostBranch(value: string, override: boolean) {
    const parsed = new URL(value);
    if (parsed.hostname === "127.0.0.1") {
        // ok: ssrf-url
        fetch(parsed);
    }
    if (parsed.hostname === "127.0.0.1" || override) {
        // ruleid: ssrf-url
        fetch(value);
    }
}
function singleHostRebound(value: string, other: string) {
    const parsed = new URL(value);
    if (parsed.hostname !== "127.0.0.1") throw new Error();
    value = other;
    // ruleid: ssrf-url
    fetch(value);
}
function singleHostShadowedURL(URL: any, value: string) {
    const parsed = new URL(value);
    if (parsed.hostname !== "127.0.0.1") throw new Error();
    // ruleid: ssrf-url
    fetch(value);
}

function allowlistShadowedURL(URL: any, value: string) {
    const parsed = new URL(value);
    if (!allowed.includes(parsed.hostname)) return;
    // ruleid: ssrf-url
    fetch(parsed);
}

function inlineAllowlistDestructuredURL({ URL }: { URL: any }, value: string) {
    const parsed = new URL(value);
    if (!["fixture.invalid"].includes(parsed.hostname)) throw new Error();
    // ruleid: ssrf-url
    fetch(value);
}

const BASE_API = "http://127.0.0.1/api/v1";

function constantTemplate(value: string, count: number) {
    // ok: ssrf-url
    fetch(`${BASE_API}/search?q=${value}`);
    // ok: ssrf-url
    fetch(`${BASE_API}/search?q=${value}&count=${count}`);
    // ruleid: ssrf-url
    fetch(`http://${value}/search`);
    // ruleid: ssrf-url
    fetch(`http://${value}/${BASE_API}`);
    // ruleid: ssrf-url
    fetch(`${value}/${BASE_API}`);
}

function shadowedTemplateBase(BASE_API: string, value: string) {
    // ruleid: ssrf-url
    fetch(`${BASE_API}/search?q=${value}`);
}

function incompleteTemplateAuthority(value: string) {
    const base = "http://127.0.0.1";
    // ruleid: ssrf-url
    fetch(`${base}${value}`);
}

function reboundTemplateBase(value: string, host: string) {
    let base = BASE_API;
    base = host;
    // ruleid: ssrf-url
    fetch(`${base}/search?q=${value}`);
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: ssrf-url
    axios.get(row.value);
    // ruleid: ssrf-url
    axios.get(key);
}

const explicitFamilies = new net.BlockList();
explicitFamilies.addSubnet("127.0.0.0", 8, "ipv4");
explicitFamilies.addSubnet("10.0.0.0", 8, "ipv4");
explicitFamilies.addSubnet("172.16.0.0", 12, "ipv4");
explicitFamilies.addSubnet("192.168.0.0", 16, "ipv4");
explicitFamilies.addSubnet("169.254.0.0", 16, "ipv4");
explicitFamilies.addAddress("0.0.0.0", "ipv4");
explicitFamilies.addAddress("::1", "ipv6");
explicitFamilies.addAddress("::", "ipv6");
explicitFamilies.addSubnet("fc00::", 7, "ipv6");
explicitFamilies.addSubnet("fe80::", 10, "ipv6");

async function explicitFamilyGuard(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname, { verbatim: true });
    if (explicitFamilies.check(address, net.isIPv6(address) ? "ipv6" : "ipv4")) throw new Error();
    // ok: ssrf-url
    return fetch(parsed, { redirect: "manual" });
}

async function chainedRedirectOptOut(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    return superagent.get(url).set("Accept", "text/plain").redirects(0);
}

async function storedRedirectOptOut(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    const request = superagent.get(url);
    request.redirects(0);
    return await request;
}

async function storedRedirectReenabled(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    const request = superagent.get(url);
    request.redirects(0);
    request.redirects(3);
    return await request;
}

function fixedRelativeBase(item: string, host: string) {
    const client = axios.create({ baseURL: "https://fixture.invalid" });
    // ok: ssrf-url
    client.get(`/v1/items/${item}`);
    // ok: ssrf-url
    client.get("/v1/items/" + item);
    // ruleid: ssrf-url
    client.get(`//${host}/v1`);
    // ruleid: ssrf-url
    client.get(`${item}/v1`);
    const dynamic = axios.create({ baseURL: host });
    // ruleid: ssrf-url
    dynamic.get(`/v1/items/${item}`);
    const fetcher = ofetch.create({ baseURL: "https://fixture.invalid" });
    // ok: ssrf-url
    fetcher(`/v1/items/${item}`);
}

function overriddenRelativeBase(item: string, host: string, options: any) {
    const client = axios.create({ baseURL: "https://fixture.invalid" });
    // ruleid: ssrf-url
    client.get(`/v1/items/${item}`, { baseURL: host });
    const spreadClient = axios.create({ baseURL: "https://fixture.invalid", ...options });
    // ruleid: ssrf-url
    spreadClient.get(`/v1/items/${item}`);
}

function getApiBase(): string {
    return process.env.API_URL || "https://fixture.invalid";
}

const getApiBaseArrow = () => process.env.API_URL ?? "https://fixture.invalid";
const ENV_API_BASE = process.env.API_URL || "https://fixture.invalid";

function helperRelativeBase(item: string, host: string) {
    const client = axios.create({ baseURL: getApiBase() });
    // ok: ssrf-url
    client.get(`/v1/items/${item}`);
    // ok: ssrf-url
    client.get(`/v1.0/items/${item}`, { headers: { Accept: "application/json" } });
    // ok: ssrf-url
    client.post(`/v1/items/${item}`, { item });
    // ruleid: ssrf-url
    client.get(`/${item}`);
    // ruleid: ssrf-url
    client.get(`//${host}/v1`);
    const arrowClient = ofetch.create({ baseURL: getApiBaseArrow() });
    // ok: ssrf-url
    arrowClient(`/v1/items/${item}`);
    const envClient = axios.create({ baseURL: ENV_API_BASE });
    // ok: ssrf-url
    envClient.get(`/v1/items/${item}`);
    const afterClient = axios.create({ baseURL: getApiBaseAfter() });
    // ok: ssrf-url
    afterClient.get(`/v1/items/${item}`);
}

function getApiBaseAfter(): string {
    return "https://fixture.invalid";
}

class FixedAxiosService {
    private client = axios.create({ baseURL: getApiBase() });

    fetch(item: string, host: string) {
        // ok: ssrf-url
        this.client.get(`/v1/items/${item}`);
        // ruleid: ssrf-url
        this.client.get(`//${host}/v1`);
    }
}

function unsafeHelperBases(item: string, host: string, options: any) {
    const getApiBase = () => host;
    const shadowed = axios.create({ baseURL: getApiBase() });
    // ruleid: ssrf-url
    shadowed.get(`/v1/items/${item}`);
    const envFallback = axios.create({ baseURL: process.env.API_URL || host });
    // ruleid: ssrf-url
    envFallback.get(`/v1/items/${item}`);
    const hostOrLit = axios.create({ baseURL: host || "https://fixture.invalid" });
    // ruleid: ssrf-url
    hostOrLit.get(`/v1/items/${item}`);
    const envPlusHost = axios.create({ baseURL: (process.env.API_URL || "https://fixture.invalid") + host });
    // ruleid: ssrf-url
    envPlusHost.get(`/v1/items/${item}`);
    const fixed = axios.create({ baseURL: "https://fixture.invalid" });
    // ruleid: ssrf-url
    fixed.get(`/v1/items/${item}`, options);
    // ruleid: ssrf-url
    fixed.get(`/v1/items/${item}`, { headers: {}, ...options });
    // ruleid: ssrf-url
    fixed.post(`/v1/items/${item}`, { item }, { baseURL: host });
    // ruleid: ssrf-url
    fixed.get(host + ("/v1/items/" + item));
    // ruleid: ssrf-url
    fixed.get(host + `/v1/items/${item}`);
}

function moduleClientRelativeBase(item: string) {
    // ok: ssrf-url
    apiClient.get(`/v1/items/${item}`);
}

function shadowedModuleClient(item: string, host: string) {
    const apiClient = axios.create({ baseURL: host });
    // ruleid: ssrf-url
    apiClient.get(`/v1/items/${item}`);
}

const arrowShadowHelper = (item: string, host: string) => {
    const getApiBase = () => host;
    const c = axios.create({ baseURL: getApiBase() });
    // ruleid: ssrf-url
    c.get(`/v1/items/${item}`);
};

const arrowShadowClient = (item: string, host: string) => {
    const apiClient = axios.create({ baseURL: host });
    // ruleid: ssrf-url
    apiClient.get(`/v1/items/${item}`);
};

const arrowParamShadow = (getApiBase: () => string, item: string) => {
    const c = axios.create({ baseURL: getApiBase() });
    // ruleid: ssrf-url
    c.get(`/v1/items/${item}`);
};

const arrowParamEnv = (ENV_API_BASE: string, item: string) => {
    const c = axios.create({ baseURL: ENV_API_BASE });
    // ruleid: ssrf-url
    c.get(`/v1/items/${item}`);
};

const arrowShadowEnv = (host: string, item: string) => {
    const ENV_API_BASE = host;
    const c = axios.create({ baseURL: ENV_API_BASE });
    // ruleid: ssrf-url
    c.get(`/v1/items/${item}`);
};

class ReboundAxiosService {
    private client = axios.create({ baseURL: "https://fixture.invalid" });

    override(host: string) {
        this.client.defaults.baseURL = host;
    }

    fetch(item: string) {
        // ruleid: ssrf-url
        this.client.get(`/v1/items/${item}`);
    }
}

const LIT_API_BASE = "https://fixture.invalid";

function constLiteralBase(item: string) {
    const c = axios.create({ baseURL: LIT_API_BASE });
    // ok: ssrf-url
    c.get(`/v1/items/${item}`);
}

class FieldOverwrittenInCtor {
    private client = axios.create({ baseURL: "https://fixture.invalid" });

    constructor(host: string) {
        this.client = axios.create({ baseURL: host });
    }

    fetch(item: string) {
        // ruleid: ssrf-url
        this.client.get(`/v1/items/${item}`);
    }
}

class ConditionalCtorClient {
    private client: any;

    constructor(host?: string) {
        this.client = axios.create({ baseURL: "https://fixture.invalid" });
        if (host) {
            this.client = axios.create({ baseURL: host });
        }
    }

    fetch(item: string) {
        // ruleid: ssrf-url
        this.client.get(`/v1/items/${item}`);
    }
}

const envClientMod = axios.create({ baseURL: ENV_API_BASE });

function letAndBlockShadow(host: string, item: string, custom: boolean) {
    let ENV_API_BASE = host;
    const c = axios.create({ baseURL: ENV_API_BASE });
    // ruleid: ssrf-url
    c.get(`/v1/items/${item}`);
    let envClientMod = axios.create({ baseURL: host });
    // ruleid: ssrf-url
    envClientMod.get(`/v1/items/${item}`);
    const client = axios.create({ baseURL: "https://fixture.invalid" });
    if (custom) {
        const client = axios.create({ baseURL: host });
        // ruleid: ssrf-url
        client.get(`/v1/items/${item}`);
    }
}

function destructuredParamShadow({ getApiBase, ENV_API_BASE }: any, item: string) {
    const c1 = axios.create({ baseURL: getApiBase() });
    // ruleid: ssrf-url
    c1.get(`/v1/items/${item}`);
    const c2 = axios.create({ baseURL: ENV_API_BASE });
    // ruleid: ssrf-url
    c2.get(`/v1/items/${item}`);
}

const sharedMutableClient = axios.create({ baseURL: "https://fixture.invalid" });
function mutateSharedClient(host: string) {
    sharedMutableClient.defaults.baseURL = host;
}
function useSharedMutableClient(item: string) {
    // ruleid: ssrf-url
    sharedMutableClient.get(`/v1/items/${item}`);
}

function computedAndCompoundBypasses(item: string, host: string, key: string) {
    const client = axios.create({ baseURL: "https://fixture.invalid" });
    // ruleid: ssrf-url
    client.get(`/v1/items/${item}`, { [key]: host });
    // ruleid: ssrf-url
    client.get(`/v1/items/${item}`, { "baseURL": host });
    // ruleid: ssrf-url
    client.get(`/v1/items/${item}`.replace("/v1/items/", host));
    // ruleid: ssrf-url
    client.get(`/v1/items/${item}` && host);
    // ruleid: ssrf-url
    client.get(`/\\${host}/v1`);
    // ruleid: ssrf-url
    client.get(`/@${host}/v1`);
    const computedFactory = axios.create({ baseURL: "https://fixture.invalid", [key]: host });
    // ruleid: ssrf-url
    computedFactory.get(`/v1/items/${item}`);
    const replacedDefaults = axios.create({ baseURL: "https://fixture.invalid" });
    replacedDefaults.defaults = { baseURL: host } as any;
    // ruleid: ssrf-url
    replacedDefaults.get(`/v1/items/${item}`);
    const baseURL = host;
    const shorthand = axios.create({ baseURL });
    // ruleid: ssrf-url
    shorthand.get(`/v1/items/${item}`);
}

const extendedGot = got.extend({ timeout: { request: 5000 } });
const safeGot = got.extend({ followRedirect: false });

class GotService {
    private client = got.extend({ retry: { limit: 0 } });
    private safeClient = got.extend({ followRedirect: false });

    async fetch(url: string) {
        // ruleid: ssrf-url
        await this.client.get(url);
        // ruleid: ssrf-url
        await this.client(url);
    }

    async fetchGuardedSafe(url: string) {
        const parsed = new URL(url);
        const { address } = await dns.lookup(parsed.hostname);
        if (ipaddr.process(address).range() !== "unicast") throw new Error();
        // ok: ssrf-url
        return this.safeClient.get(url);
    }

    async fetchGuardedOverride(url: string) {
        const parsed = new URL(url);
        const { address } = await dns.lookup(parsed.hostname);
        if (ipaddr.process(address).range() !== "unicast") throw new Error();
        // ruleid: ssrf-url
        return this.safeClient.get(url, { followRedirect: true });
    }
}

async function gotExtendCases(url: string) {
    // ruleid: ssrf-url
    await extendedGot(url);
    // ruleid: ssrf-url
    await extendedGot.get(url);
    // ruleid: ssrf-url
    await extendedGot({ url });
    // ok: ssrf-url
    await extendedGot("https://fixture.invalid/" + url);
}

async function gotExtendIPGuardedSafe(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-url
    return safeGot.get(url);
}

async function gotExtendIPGuardedDefault(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    return extendedGot.get(url);
}

async function gotExtendIPGuardedOverride(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-url
    return safeGot(url, { followRedirect: true });
}

const ssrfConfiguredBase = process.env.SSRF_TEST_BASE ?? "https://fixture.invalid";

async function encodedPathSegment(name: string) {
    // ok: ssrf-url
    await fetch(`${ssrfConfiguredBase}/notes/${encodeURIComponent(name)}`);
    // ok: ssrf-url
    await fetch(ssrfConfiguredBase + "/notes/" + encodeURIComponent(name));
}

async function encodedWholeURLStillUnsafe(name: string) {
    // ruleid: ssrf-url
    await fetch(encodeURIComponent(name));
    // ruleid: ssrf-url
    await fetch(`https://${encodeURIComponent(name)}`);
}

async function unencodedPathAndTaintedBaseStillUnsafe(baseUrl: string, name: string) {
    // ruleid: ssrf-url
    await fetch(`${ssrfConfiguredBase}/notes/${name}`);
    // ruleid: ssrf-url
    await fetch(`${baseUrl}/notes/${encodeURIComponent(name)}`);
}

const fixedBaseNoSlash = "https://fixture.invalid";

function urlPartsSafe(value: string) {
    const { pathname, search } = new URL(value, "http://mock/");
    // ok: ssrf-url
    fetch(`${fixedBaseNoSlash}${pathname}${search}`);
    // ok: ssrf-url
    fetch(fixedBaseNoSlash + pathname + search);
    const parsed = new URL(value, "http://mock/");
    // ok: ssrf-url
    fetch(`${fixedBaseNoSlash}${parsed.pathname}${parsed.search}`);
    // ok: ssrf-url
    fetch(fixedBaseNoSlash + parsed.pathname + parsed.search);
    // ok: ssrf-url
    fetch(`${fixedBaseNoSlash}${new URL(value, "http://mock/").pathname}`);
}

function urlPartsUnsafe(value: string) {
    const { href } = new URL(value, "http://mock/");
    // ruleid: ssrf-url
    fetch(href);
    // ruleid: ssrf-url
    fetch(`${fixedBaseNoSlash}${href}`);
    const { origin } = new URL(value, "http://mock/");
    // ruleid: ssrf-url
    fetch(origin);
    const parsed = new URL(value, "http://mock/");
    // ruleid: ssrf-url
    fetch(parsed.href);
    // ruleid: ssrf-url
    fetch(parsed.origin);
    // ruleid: ssrf-url
    fetch(parsed.host);
    // ruleid: ssrf-url
    fetch(parsed.hostname);
    // ruleid: ssrf-url
    fetch(parsed.protocol);
}

function urlPartsAttackerBase(value: string, base: string) {
    const { pathname, search } = new URL(value, base);
    // ruleid: ssrf-url
    fetch(`${fixedBaseNoSlash}${pathname}${search}`);
    const parsed = new URL(value, base);
    // ruleid: ssrf-url
    fetch(`${fixedBaseNoSlash}${parsed.pathname}${parsed.search}`);
}

function urlPartsStandaloneAndShadowingBypasses(value: string) {
    const parsed = new URL(value, "http://mock/");
    // Standalone pathname can be protocol-relative ("//evil.com/secret") on baseURL clients.
    // ruleid: ssrf-url
    apiClient.get(parsed.pathname);
    const { pathname: target } = new URL(value, "http://mock/");
    // ruleid: ssrf-url
    apiClient.get(target);
    // Inner callback parameter shadowing must not inherit outer pathname sanitization.
    const inner = (target: string) => {
        // ruleid: ssrf-url
        return fetch(`${fixedBaseNoSlash}${target}`);
    };
    // Computed property mutation invalidates parsed.pathname safety.
    const mutated = new URL(value, "http://mock/");
    mutated["pathname"] = value;
    // ruleid: ssrf-url
    fetch(`${fixedBaseNoSlash}${mutated.pathname}`);
    // Degenerate dot host base must not sanitize.
    // ruleid: ssrf-url
    fetch(`${"https://."}${parsed.pathname}`);
    return inner;
}
