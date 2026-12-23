import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import axios from "axios";
import { z } from "zod";

const config = { baseURL: "https://api.example.com" };
const client = axios.create({ baseURL: config.baseURL });
const server = new McpServer({ name: "boards-demo", version: "1.0.0" });

server.tool("get_board", "Get a board by id", { boardId: z.string() }, async ({ boardId }) => {
  const prefix = "/boards/";
  const path = prefix + encodeURIComponent(boardId);
  const resp = await client.get(path);
  return { content: [{ type: "text", text: String(resp.data) }] };
});

server.tool("get_board_alt", "Get a board by id via inline path", { boardId: z.string() }, async ({ boardId }) => {
  const resp = await axios.get("/boards/" + boardId, { baseURL: config.baseURL });
  return { content: [{ type: "text", text: String(resp.data) }] };
});

await server.connect(new StdioServerTransport());
