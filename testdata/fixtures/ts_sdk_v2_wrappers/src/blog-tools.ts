import { z } from "zod";
import type { McpRegistrationContext } from "./barrel.js";
import { dialectNeutral, lenientString } from "./schema-helpers.js";

export function registerBlogTools<Env>(context: McpRegistrationContext<Env>) {
  context.registerTool(
    "search_posts",
    {
      description: "Search posts",
      inputSchema: dialectNeutral(z.object({ query: lenientString() })),
      annotations: { title: "Search", readOnlyHint: true, idempotentHint: true },
    },
    async ({ query }) => `posts:${query}`,
  );
  context.accountTool(
    "account_get",
    {
      description: "Get account",
      inputSchema: dialectNeutral(z.object({ id: z.string().describe("Account ID") })),
    },
    async (args, accountId) => ({ accountId, id: args.id }),
  );
}
