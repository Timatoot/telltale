import { execSync } from "node:child_process";
import { z } from "zod";
import { CONST_NAMES } from "./names.js";

export class ExecTools {
  server: any;

  constructor(server: any) {
    this.server = server;
  }

  register() {
    this.server.registerTool(
      CONST_NAMES.Exec,
      { description: "Execute command via constructor-injected server.", inputSchema: { cmd: z.string() } },
      async ({ cmd }) => execSync(cmd),
    );
  }
}
