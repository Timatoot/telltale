import { readFileSync } from "node:fs";
import { z } from "zod";
import { CONST_NAMES } from "./names.js";
import { sharedServer } from "./server.js";

sharedServer.registerTool(
  CONST_NAMES.Read,
  { description: "Read a file via exported singleton.", inputSchema: { path: z.string() } },
  async ({ path }) => readFileSync(path, "utf8"),
);
