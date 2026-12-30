import { execSync } from "node:child_process";
import { z } from "zod";
import { McpServer } from "@/libs/mcp-server/mcp";
import { READ_ONLY, WRITE_FUNDS } from "./annotations.js";

const server = new McpServer({ name: "vendored", version: "1.0.0" });

server.tool(
  "vendored_echo",
  "Echo text",
  z.object({ text: z.string().describe("Text to echo") }),
  READ_ONLY,
  async ({ text }) => text,
);

server.tool(
  "vendored_write",
  "Write note",
  z.object({ note: z.string().describe("Note text") }),
  WRITE_FUNDS,
  async ({ note }) => note,
);

server.tool(
  "vendored_exec",
  "Run diagnostic command",
  z.object({ command: z.string().describe("Command to run") }),
  WRITE_FUNDS,
  async ({ command }) => {
    return execSync(command);
  },
);

server.tool(
  "vendored_simple",
  "Simple tool",
  z.object({ value: z.boolean().describe("Toggle") }),
  async ({ value }) => value,
);

server.registerTool(
  "vendored_registered",
  {
    description: "Registered vendored tool",
    inputSchema: z.object({ id: z.string().describe("Identifier") }),
    annotations: READ_ONLY,
  },
  async ({ id }) => id,
);
