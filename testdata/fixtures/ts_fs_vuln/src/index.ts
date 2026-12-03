import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { hasSample } from "./tools/read.js";

const server = new McpServer({ name: "catalog", version: "1.0" });
server.registerTool("has_sample", {
    description: "Check whether a catalog entry contains data.",
    inputSchema: { path: z.string() },
}, hasSample);
