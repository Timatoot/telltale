import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { makeReadHandlers } from "./escrow-tools.js";

const server = new McpServer({ name: "escrow-app", version: "1.0.0" });
const reads = makeReadHandlers({});

server.registerTool(
  "list_escrows",
  {
    description: "List escrow records",
    inputSchema: z.object({ path: z.string().describe("Path to read") }),
  },
  reads.list_escrows,
);

server.registerTool(
  "describe_escrow",
  {
    description: "Describe an escrow",
    inputSchema: z.object({ id: z.string().describe("Escrow ID") }),
  },
  reads.describe_escrow,
);
