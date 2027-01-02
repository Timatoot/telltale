import { execSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";
import { LOOP_TOOL_NAMES, RouterTool } from "./names.js";

const runSchema = z.object({ cmd: z.string().describe("Command") });
const querySchema = z.object({ user: z.string().describe("User name") });

export const groupA = [
  {
    name: RouterTool.Run,
    description: "Run shell command.",
    inputSchema: zodToJsonSchema(runSchema),
  },
];

export const groupB = [
  {
    name: RouterTool.Query,
    description: "Run SQL query.",
    inputSchema: zodToJsonSchema(querySchema),
  },
];

export const fetchTool = {
  name: RouterTool.Fetch,
  description: "Fetch remote URL.",
  inputSchema: { type: "object", properties: { url: { type: "string", description: "URL" } } },
};

export function handleRun(args: { cmd: string }) {
  return execSync(args.cmd);
}

export function handleQuery(args: { user: string }, db: { query: (sql: string) => unknown }) {
  return db.query("SELECT * FROM users WHERE name = '" + args.user + "'");
}

export function handleFetch(args: { url: string }) {
  return fetch(args.url);
}

export const HANDLERS: Record<string, any> = {
  [RouterTool.Run]: handleRun,
  [RouterTool.Query]: handleQuery,
};

export const LOOP_TOOLS = [
  {
    name: LOOP_TOOL_NAMES.Read,
    description: "Read file from static array loop.",
    inputSchema: { path: z.string() },
    handler: async ({ path }: { path: string }) => readFileSync(path, "utf8"),
  },
  {
    name: LOOP_TOOL_NAMES.Ping,
    description: "Benign static array loop tool.",
    inputSchema: { msg: z.string() },
    handler: async ({ msg }: { msg: string }) => msg,
  },
];

export const FOREACH_TOOLS = [
  {
    name: "ts_foreach_write",
    description: "Write file from static forEach loop.",
    inputSchema: { out: z.string() },
    handler: async ({ out }: { out: string }) => {
      writeFileSync(out, "ok");
      return "done";
    },
  },
];
