import * as dns from "node:dns/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import axios from "axios";
import ipaddr from "ipaddr.js";
import * as undici from "undici";
import { z } from "zod";

const ALLOWED_HOSTS = ["fixture.invalid", "api.fixture.invalid"];
const server = new McpServer({ name: "v7-ssrf-benign-ts", version: "1.0.0" });

server.registerTool(
  "ts_fetch_manual",
  { description: "IP-guarded fetch with redirect: manual.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await fetch(parsed, { redirect: "manual" });
    return res.text();
  },
);

server.registerTool(
  "ts_undici_default_safe",
  { description: "IP-guarded undici.request (defaults to 0 redirections).", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await undici.request(parsed);
    return String(res.statusCode);
  },
);

server.registerTool(
  "ts_axios_no_redirects",
  { description: "IP-guarded axios.get with maxRedirects: 0.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await axios.get(url, { maxRedirects: 0 });
    return String(res.status);
  },
);

server.registerTool(
  "ts_literal_allowlist",
  { description: "Literal hostname allowlist stays clean.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
      throw new Error("blocked");
    }
    const res = await fetch(parsed);
    return res.text();
  },
);
