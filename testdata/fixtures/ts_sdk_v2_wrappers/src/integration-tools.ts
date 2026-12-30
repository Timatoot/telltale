import { z } from "zod";
import type { McpRegistrationContext } from "./barrel.js";

const toolDefinitions = [
  {
    name: "int_one",
    description: "Integration one",
    params: { a: z.string().describe("A value") },
    handler: async ({ a }: { a: string }) => `one:${a}`,
  },
  {
    name: "int_two",
    description: "Integration two",
    params: { b: z.coerce.number() },
    handler: async ({ b }: { b: number }) => `two:${b}`,
  },
  {
    name: "int_three",
    description: "Integration three",
    params: { c: z.boolean() },
    handler: async ({ c }: { c: boolean }) => `three:${c}`,
  },
];

export function registerIntegrationsTools<Env>(context: McpRegistrationContext<Env>) {
  toolDefinitions.forEach(({ name, description, params, handler }) => {
    context.accountTool(
      name,
      { description, inputSchema: z.object(params) },
      async (toolParams, accountId) => {
        const res = await handler(toolParams as never);
        return { content: [{ type: "text", text: JSON.stringify({ accountId, data: res }) }] };
      },
    );
  });
}
