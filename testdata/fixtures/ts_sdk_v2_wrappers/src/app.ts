import { createMcpHandler } from "agents/mcp";
import { McpServer } from "@modelcontextprotocol/core";
import { z } from "zod";
import { P, TOOLS } from "./constants.js";
import { createRegistrationContext } from "./context.js";
import { registerBlogTools } from "./blog-tools.js";
import { registerIntegrationsTools } from "./integration-tools.js";
import { registerSchemaTools } from "./schema-tools.js";
import { registerWebFetchTool } from "./web-tools.js";
import { createAuthenticatedMcpApp } from "./mcp-app.js";
import { lenientString } from "./schema-helpers.js";

const server = new McpServer({ name: "sdk-wrappers", version: "1.0.0" });
const context = createRegistrationContext({ request: {} }, server, {});
registerBlogTools(context);
registerIntegrationsTools(context);
registerSchemaTools(context);
registerWebFetchTool(server);
registerWebFetchTool(server, "crawling_sdk");
createAuthenticatedMcpApp({
  scopes: {},
  register(context) {
    context.registerTool(
      "inline_status",
      { description: "Inline status", inputSchema: z.object({ verbose: z.boolean() }) },
      async ({ verbose }) => ({ ok: verbose }),
    );
  },
});

server.registerTool(
  TOOLS.guide,
  {
    description: "Guide for SDK wrappers",
    inputSchema: z.object({ topic: lenientString() }),
  },
  async ({ topic }) => topic,
);
server.registerResource("sdk_guide", TOOLS.uri, {}, async () => ({ contents: [] }));
server.registerResource("sdk_direct", P + "://direct", {}, async () => ({ contents: [] }));

createMcpHandler((handlerServer) => {
  handlerServer.registerTool(
    "handler_ping",
    {
      description: "Ping via createMcpHandler callback",
      inputSchema: z.object({ value: lenientString() }),
    },
    async ({ value }) => value,
  );
});
