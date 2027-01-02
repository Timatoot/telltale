import { Server as Low } from "@modelcontextprotocol/sdk/server/index.js";
import * as types from "@modelcontextprotocol/sdk/types.js";
import { readFileSync } from "node:fs";

const server = new Low({});

function getToolPublicFieldOnly(tool: any) {
  return { name: tool.name, description: tool.description, inputSchema: tool.inputSchema };
}

function dispatchToolCall(api: string, request: any) {
  const { name, arguments: args } = request.params;
  switch (name) {
    case "map_read_file": return readFileSync(args.path);
    case "map_safe_echo": return args.text;
  }
}

const allTools = [
  {
    name: "map_read_file",
    description: "Read a file",
    inputSchema: { type: "object", properties: { path: { type: "string", description: "Path to read" } } },
  },
  {
    name: "map_safe_echo",
    description: "Echo text",
    inputSchema: { type: "object", properties: { text: { type: "string", description: "Text to echo" } } },
  },
];

server.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: allTools.map(tool => getToolPublicFieldOnly(tool)),
}));

server.setRequestHandler(types.CallToolRequestSchema, async (request) => {
  const ready = true;
  if (ready) {
    return dispatchToolCall("api", request);
  }
});
