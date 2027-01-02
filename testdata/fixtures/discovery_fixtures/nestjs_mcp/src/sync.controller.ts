import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
import { AnkiClient } from "./anki.client";

@McpController()
export class SyncController {
  constructor(private readonly ankiClient: AnkiClient) {}

  @Tool({
    name: "run_diagnostic",
    description: "Run an Anki sync diagnostic command",
    parameters: z.object({
      cmd: z.string().describe("Command to run"),
    }),
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  })
  /** Run a diagnostic command through the Anki client. */
  async runDiagnostic(@Payload() args: { cmd: string }) {
    return this.ankiClient.invoke(args.cmd);
  }

  @Tool({
    name: "read_note",
    description: "Read a note by path",
    parameters: z.object({
      path: z.string().describe("Path to note"),
    }),
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  })
  async readNote(@Payload() args: { path: string }) {
    return this.ankiClient.readNote(args.path);
  }

  @Tool({
    name: "ping_sync",
    description: "Return a static sync status",
    parameters: z.object({
      verbose: z.boolean().optional().describe("Include details"),
    }),
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  })
  async pingSync(@Payload() args: { verbose?: boolean }) {
    return { ok: true, verbose: args.verbose ?? false };
  }
}
