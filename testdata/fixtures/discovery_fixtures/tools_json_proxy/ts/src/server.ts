import { Server as Low } from "@modelcontextprotocol/sdk/server/index.js";
import * as types from "@modelcontextprotocol/sdk/types.js";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(readFileSync(new URL("../tools.json", import.meta.url), "utf8"));
const server = new Low({ name: "tier2-tools-proxy", version: "1.0.0" });

server.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: manifest.tools }));
server.setRequestHandler(types.CallToolRequestSchema, async (request) => proxy.callTool(request.params));
