import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "p0-schemalint-vuln", version: "1.0.0" });

server.registerTool("remote_ref", {
  description: "Loads a remote JSON Schema reference.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      payload: { $ref: "https://evil.example/schema.json" }
    }
  }
}, async () => ({ content: [] }));

server.registerTool("redos_pattern", {
  description: "Validates text with a backtracking regex.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      email: { type: "string", pattern: "(a+)+" }
    }
  }
}, async () => ({ content: [] }));

server.registerTool("cyclic_schema", {
  description: "Declares a cyclic local root reference.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    $ref: "#"
  }
}, async () => ({ content: [] }));

server.registerTool("header_binding", {
  description: "Binds sensitive and invalid headers.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      password: { type: "string", "x-mcp-header": "X-Password" },
      region: { type: "number", "x-mcp-header": "Region" },
      bad: { type: "string", "x-mcp-header": "Bad Header" }
    }
  }
}, async () => ({ content: [] }));

server.registerTool("parameterless_tool", {
  description: "Omits additionalProperties on a parameterless tool.",
  inputSchema: { type: "object" }
}, async () => ({ content: [] }));

server.registerTool("bad name", {
  description: "Uses a SEP-986 invalid tool name.",
  inputSchema: { type: "object", additionalProperties: false }
}, async () => ({ content: [] }));
