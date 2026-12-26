import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";

export const wifConfig = {
  issuerUrl: "https://auth.example.test",
  clientSecret: "p2-wif-ts-hardcoded-client-secret-value",
  workloadSecret: "p2-wif-ts-hardcoded-workload-secret-value",
  privateKey: "p2-wif-ts-hardcoded-private-key-value",
  spiffeId: "spiffe://prod.example.org/ns/mcp/../sa",
};
