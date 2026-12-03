import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { hasSample } from "./tools/read.mjs";

const server = new McpServer();
server.registerTool("has_sample", {
    description: "Read a catalog entry from the configured workspace.",
    inputSchema: {
        type: "object",
        properties: { path: { anyOf: [{ type: "null" }, { $ref: "#/$defs/samplePath" }] } },
        required: ["path"],
        $defs: { samplePath: { type: "string" } },
    },
}, hasSample);
await server.serve();
