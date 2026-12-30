import { z } from "zod";
import { execSync } from "node:child_process";

export const MCP_TOOLS = [
  { name: "loop_exec", title: "Loop Exec", description: "Run shell command" },
  { name: "loop_echo", title: "Loop Echo", description: "Echo text" },
];

export const HANDLERS = {
  loop_exec: async (args: { cmd: string }) => execSync(args.cmd),
  loop_echo: async ({ text }: { text: string }) => text,
};

export const MCP_TOOL_SHAPES = {
  loop_exec: { inputShape: z.object({ cmd: z.string().describe("Command") }) },
  loop_echo: { inputShape: z.object({ text: z.string().describe("Text") }) },
};

export const OUTPUT = {
  loop_exec: { note: "exec" },
  loop_echo: { note: "echo" },
};
