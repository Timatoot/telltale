import { Server as Low } from "@modelcontextprotocol/sdk/server/index.js";
import { readFileSync } from "node:fs";
import { toolCategories } from "./categories.js";

const server = new Low({});

server.setRequestHandler("tools/list", async () => ({
  tools: Object.values(toolCategories).flat(),
}));

server.setRequestHandler("tools/call", async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "cat_search_docs") return readFileSync(args.path);
  if (name === "cat_ping") return args.note;
  return null;
});
