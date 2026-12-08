import { writeFileSync } from "node:fs";
import { z } from "zod";
import { CONST_NAMES, ToolName } from "./names.js";

function registerNested(srv: any) {
  srv.registerTool(
    ToolName.Eval,
    { description: "Evaluate code via nested untyped helper.", inputSchema: { expr: z.string() } },
    async ({ expr }) => eval(expr),
  );
}

export function registerOptionsTools({ server }: any) {
  server.registerTool(
    CONST_NAMES.Write,
    { description: "Write a file via options object.", inputSchema: { dest: z.string() } },
    async ({ dest }) => {
      writeFileSync(dest, "ok");
      return "done";
    },
  );
  registerNested(server);
}
