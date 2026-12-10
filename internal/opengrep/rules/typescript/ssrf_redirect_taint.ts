import axios from "axios";
import got from "got";
import ky from "ky";
import nodeFetch from "node-fetch";
import { ofetch } from "ofetch";
import superagent from "superagent";
import * as undici from "undici";
import http from "node:http";
import * as dns from "node:dns/promises";
import * as net from "node:net";
import ip from "ip";
import ipaddr from "ipaddr.js";

const allowed = ["fixture.invalid"];

const blockedDual = new net.BlockList();
blockedDual.addSubnet("127.0.0.0", 8);
blockedDual.addSubnet("10.0.0.0", 8);
blockedDual.addSubnet("172.16.0.0", 12);
blockedDual.addSubnet("192.168.0.0", 16);
blockedDual.addSubnet("169.254.0.0", 16);
blockedDual.addAddress("::1", "ipv6");
blockedDual.addSubnet("fc00::", 7, "ipv6");
blockedDual.addSubnet("fe80::", 10, "ipv6");

const safeAxios = axios.create({ maxRedirects: 0 });
const defaultAxios = axios.create({ timeout: 5000 });

async function fetchDefaultFollow(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-redirect-bypass
    return fetch(parsed);
}

async function fetchExplicitFollow(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-redirect-bypass
    return fetch(url, { redirect: "follow" });
}

async function fetchManualSafe(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-redirect-bypass
    return fetch(parsed, { redirect: "manual" });
}

async function fetchErrorSafe(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-redirect-bypass
    return fetch(parsed, { redirect: "error" });
}

async function nodeFetchAndRequest(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address)) throw new Error();
    // ruleid: ssrf-redirect-bypass
    await nodeFetch(url);
    // ruleid: ssrf-redirect-bypass
    await fetch(new Request(url));
    // ok: ssrf-redirect-bypass
    await fetch(new Request(url, { redirect: "manual" }));
}

async function axiosCases(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.parse(address).range() !== "unicast") throw new Error();
    // ruleid: ssrf-redirect-bypass
    await axios.get(url);
    // ruleid: ssrf-redirect-bypass
    await axios.get(url, { maxRedirects: 5 });
    // ruleid: ssrf-redirect-bypass
    await defaultAxios.get(url);
    // ok: ssrf-redirect-bypass
    await axios.get(url, { maxRedirects: 0 });
    // ok: ssrf-redirect-bypass
    await safeAxios.get(url);
}

async function gotKySuperagentOfetch(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address)) throw new Error();
    // ruleid: ssrf-redirect-bypass
    await got(url);
    // ok: ssrf-redirect-bypass
    await got(url, { followRedirect: false });
    // ruleid: ssrf-redirect-bypass
    await ky.get(url);
    // ok: ssrf-redirect-bypass
    await ky.get(url, { redirect: "manual" });
    // ruleid: ssrf-redirect-bypass
    await superagent.get(url);
    // ok: ssrf-redirect-bypass
    await superagent.get(url).redirects(0);
    // ruleid: ssrf-redirect-bypass
    await ofetch(url);
    // ok: ssrf-redirect-bypass
    await ofetch(url, { redirect: "error" });
}

async function undiciCases(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-redirect-bypass
    await undici.request(parsed);
    // ok: ssrf-redirect-bypass
    await undici.request(parsed, { maxRedirections: 0 });
    // ruleid: ssrf-redirect-bypass
    await undici.request(parsed, { maxRedirections: 3 });
    // ruleid: ssrf-redirect-bypass
    await undici.fetch(parsed);
    // ok: ssrf-redirect-bypass
    await undici.fetch(parsed, { redirect: "manual" });
}

async function httpNativeSafe(url: string) {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (blockedDual.check(address)) throw new Error();
    // ok: ssrf-redirect-bypass
    return http.get(parsed);
}

async function unguardedAndIncompleteClean(url: string, other: string) {
    // ok: ssrf-redirect-bypass
    await fetch(url);
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ip.isPrivate(address)) throw new Error();
    // ok: ssrf-redirect-bypass
    await fetch(parsed);
    if (ipaddr.process(address).range() !== "unicast") throw new Error();
    // ok: ssrf-redirect-bypass
    await fetch(other);
}

function literalAllowlistClean(url: string) {
    const parsed = new URL(url);
    if (!allowed.includes(parsed.hostname)) return;
    // ok: ssrf-redirect-bypass
    return fetch(parsed);
}
