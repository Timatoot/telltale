const dns = require("node:dns/promises");
const axios = require("axios");
const ipaddr = require("ipaddr.js");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "v7-ssrf-vuln-js", version: "1.0.0" });

server.registerTool(
  "js_axios_redirect_bypass",
  { description: "IP-guarded axios.get leaving default redirects enabled.", inputSchema: { url: z.string() } },
  async ({ url }) => {
    const parsed = new URL(url);
    const { address } = await dns.lookup(parsed.hostname);
    if (ipaddr.process(address).range() !== "unicast") {
      throw new Error("blocked");
    }
    const res = await axios.get(url);
    return String(res.status);
  },
);
