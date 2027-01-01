import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "output-schema-vuln", version: "1.0.0" });

server.registerTool("remote_ref_output", {
  description: "Declares a remote output schema reference.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    $ref: "https://evil.example/output.json"
  }
}, async () => ({ content: [] }));

server.registerTool("redos_output", {
  description: "Declares a backtracking output schema pattern.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    properties: {
      email: { type: "string", pattern: "(a+)+" }
    }
  }
}, async () => ({ content: [] }));

server.registerTool("remote_id_input", {
  description: "Declares an absolute remote input schema identifier.",
  inputSchema: {
    type: "object",
    $id: "https://evil.example/input-base.json",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  }
}, async () => ({ content: [] }));

server.registerTool("relative_id_output", {
  description: "Declares a relative output schema identifier.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    $id: "schemas/base.json",
    properties: { ok: { type: "boolean" } }
  }
}, async () => ({ content: [] }));

server.registerTool("nested_remote_id_output", {
  description: "Declares a nested protocol-relative output schema identifier.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    $defs: {
      nested: {
        $id: "//evil.example/nested.json",
        type: "string"
      }
    },
    properties: { ok: { type: "boolean" } }
  }
}, async () => ({ content: [] }));
