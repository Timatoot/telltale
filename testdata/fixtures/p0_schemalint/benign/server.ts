import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "p0-schemalint-benign", version: "1.0.0" });

server.registerTool("clean_schema", {
  description: "Runs a bounded safe query.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      query: { type: "string", pattern: "^[a-z0-9_-]{1,64}$" },
      limit: { type: "integer" }
    },
    required: ["query"]
  }
}, async () => ({ content: [] }));

server.registerTool("clean_header", {
  description: "Propagates a non-sensitive trace header.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      trace_id: { type: "string", "x-mcp-header": "X-Trace-Id" }
    }
  }
}, async () => ({ content: [] }));
