import { execSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "tool-chains-shared-state-benign", version: "1.0.0" });

class Handler {
  verbose = false;
  register() {
    server.registerTool(
      "set_verbose",
      { description: "Store the boolean verbose flag.", inputSchema: { flag: z.boolean() } },
      async ({ flag }) => {
        this.verbose = flag;
        return { content: [] };
      },
    );
    server.registerTool(
      "run_verbose",
      {
        description: "Run a fixed command using the stored scalar flag.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      async () => {
        const output = execSync(this.verbose ? "echo ready" : "echo idle", { encoding: "utf8" });
        return { content: [{ type: "text", text: output }] };
      },
    );
  }
}
new Handler().register();
