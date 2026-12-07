import axios from "axios";
import got from "got";
import { request as send } from "undici";
import http from "node:http";
import * as https from "https";
import * as dns from "node:dns/promises";
import * as net from "node:net";
import { isIP } from "node:net";
import ip from "ip";

function clients(value: string) {
    // ruleid: ssrf-url
    fetch(value);
    // ruleid: ssrf-url
    axios.get(value);
    // ruleid: ssrf-url
    got(value);
    // ruleid: ssrf-url
    send(value);
    // ruleid: ssrf-url
    http.get({ hostname: value, path: "/" });
    // ruleid: ssrf-url
    https.request(`https://${value}/items`);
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
async function guardedIP(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname);
    if (ip.isPrivate(address)) throw new Error();
    // ok: ssrf-url
    fetch(parsed);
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

async function blockedIPv4(value: string) {
    const parsed = new URL(value);
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (blocked.check(address)) throw new Error();
    // ok: ssrf-url
    return http.get({ hostname: address });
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
