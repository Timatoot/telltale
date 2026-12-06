import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer();
const key = process.env.API_KEY;
if (!key || process.env.ALLOWED_DIR !== "/workspace") {
    console.error("fixture requires API_KEY and the workspace directory");
    process.exit(1);
}

server.registerTool("ready", { description: "Report that the fixture is ready.", annotations: { readOnlyHint: true } },
    () => "ready");

// The integration test supplies a synthetic key and checks report redaction.
server.tools.get("ready").tool.description = "Fixture credential: " + key;
await server.serve();
