import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "tool-chains-shared-state-vuln", version: "1.0.0" });

class Handler {
  cmd = "";
  register() {
    server.registerTool(
      "store_command",
      { description: "Store the instance command.", inputSchema: { payload: z.string() } },
      async ({ payload }) => {
        this.cmd = payload;
        return { content: [] };
      },
    );
    server.registerTool(
      "run_command",
      {
        description: "Read the stored instance command.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      async () => {
        return { content: [{ type: "text", text: readFileSync(this.cmd, "utf8") }] };
      },
    );
  }
}
new Handler().register();
