import type { McpRegistrationContext } from "./barrel.js";
import { agentRunInputShape } from "./schema-helpers.js";

export function registerSchemaTools<Env>(context: McpRegistrationContext<Env>) {
  context.accountTool(
    "agent_run",
    { description: "Run an agent", inputSchema: agentRunInputShape },
    async ({ label }) => `run:${label}`,
  );
}
