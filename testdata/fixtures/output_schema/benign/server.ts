import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "output-schema-benign", version: "1.0.0" });

server.registerTool("local_fragment_id", {
  description: "Uses local fragment identifiers for input and output schemas.",
  inputSchema: {
    type: "object",
    $id: "#local-fragment",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    $id: "#output-fragment",
    properties: { ok: { type: "boolean" } }
  }
}, async () => ({ content: [] }));

server.registerTool("benign_schema", {
  description: "Uses the standard JSON Schema dialect without remote references.",
  inputSchema: {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: { limit: { type: "integer", minimum: 1 } }
  },
  outputSchema: {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    properties: { total: { type: "integer" } }
  }
}, async () => ({ content: [] }));

server.registerTool("local_ref_output", {
  description: "Uses a local definition reference in the output schema.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { query: { type: "string" } }
  },
  outputSchema: {
    type: "object",
    $defs: {
      item: {
        $id: "#item",
        type: "string"
      }
    },
    properties: {
      item: { $ref: "#/$defs/item" }
    }
  }
}, async () => ({ content: [] }));
