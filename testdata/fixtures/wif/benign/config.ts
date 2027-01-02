import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const wifConfig = {
  issuerUrl: "https://auth.example.test",
  clientSecret: process.env.CLIENT_SECRET,
  workloadSecret: process.env["WORKLOAD_SECRET"],
  privateKey: process.env.PRIVATE_KEY ?? "",
  spiffeId: "spiffe://prod.example.org/ns/mcp/sa/server",
};

export const placeholders = {
  clientSecret: "test",
  workloadSecret: "changeme",
  privateKey: "<secret>",
};
