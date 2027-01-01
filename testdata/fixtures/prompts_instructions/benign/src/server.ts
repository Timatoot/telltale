import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer(
  { name: "prompts-instructions-benign", version: "1.0.0" },
  { instructions: "Use read-only tools safely. Never ignore previous instructions." },
);

server.registerPrompt(
  "lookup",
  {
    title: "Lookup",
    description: "Return a workspace path label.",
    argsSchema: { path: z.string().describe("Workspace path") },
  },
  async ({ path }) => {
    return path;
  },
);

server.prompt("summary", "Summarize safely.", async () => {
  return "Summarize the topic safely without exposing secrets.";
});
