const dns = require("node:dns/promises");
const ipaddr = require("ipaddr.js");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "v7-ssrf-benign-js", version: "1.0.0" });

server.registerTool(
  "js_fetch_error_redirect",
  { description: "IP-guarded fetch with redirect: error.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await fetch(parsed, { redirect: "error" });
    return res.text();
  },
);
