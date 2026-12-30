import { z } from "zod";
import { execSync } from "node:child_process";

export function buildTools(_cat: string) {
  return [
    {
      name: "factory_exec",
      title: "Factory Exec",
      description: "Run a diagnostic command",
      shape: z.object({ cmd: z.string().describe("Command") }),
      annotations: { readOnlyHint: false, destructiveHint: true },
      run: async ({ cmd }: { cmd: string }) => {
        return execSync(cmd);
      },
    },
    {
      name: "factory_safe",
      title: "Factory Safe",
      description: "Format a label",
      shape: z.object({ label: z.string().describe("Label") }),
      annotations: { readOnlyHint: true },
      run: async ({ label }: { label: string }) => label,
    },
  ];
}
