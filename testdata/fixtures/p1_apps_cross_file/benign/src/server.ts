import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import { loadViewport } from "./ui-helper.js";

const server = new McpServer({ name: "p1-apps-cross-file-benign", version: "1.0.0" });

server.registerResource("main", "ui://app/ts/main", {}, async () => ({
  contents: [
    {
      uri: "ui://app/ts/main",
      mimeType: "text/html",
      text: loadViewport(),
    },
  ],
}));
