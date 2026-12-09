import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { history, pinnedHistory } from "./ts-history.js";

const server = new McpServer({ name: "history", version: "1" });
server.tool("ts_history", { revision: z.string() }, ({ revision }) => history(revision));
server.tool("ts_pinned_history", { revision: z.string() }, ({ revision }) => pinnedHistory(revision));
