import * as dns from "node:dns/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import ipaddr from "ipaddr.js";
import { chromium } from "playwright";
import { z } from "zod";
import { HttpClient } from "./http_client.js";

const server = new McpServer({ name: "v7-ssrf-vuln-ts", version: "1.0.0" });

server.registerTool(
  "ts_class_fetch",
  { description: "Cross-file HttpClient class fetcher reaching axios.create().", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const api = new HttpClient();
    const res = await api.fetch(url);
    return String(res.status);
  },
);

server.registerTool(
  "ts_playwright_goto",
  { description: "Playwright page.goto SSRF sink.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.goto(url);
    await browser.close();
    return "ok";
  },
);

server.registerTool(
  "ts_redirect_bypass",
  { description: "IP-guarded fetch leaving redirects enabled (SSRF-REDIRECT-BYPASS).", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await fetch(parsed);
    return res.text();
  },
);
