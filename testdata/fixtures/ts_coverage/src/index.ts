import { FastMCP } from "fastmcp";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { echo } from "./tools/index.js";

const fast = new FastMCP({ name: "labels", version: "1.0.0" });
const subject = "sample";
fast.addTool({
    name: "echo",
    description: `Echo the ${subject} label.`,
    parameters: z.object({ text: z.string() }),
    execute: echo,
});

const low = new Server({ name: "catalog", version: "1.0" }, { capabilities: { tools: {} } });
low.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "ping", description: "Check readiness.", inputSchema: { type: "object", additionalProperties: false } }],
}));
low.setRequestHandler(CallToolRequestSchema, async (request) => {
    if (request.params.name === "ping") {
        return { content: [{ type: "text", text: "ready" }] };
    }
    throw new Error("Unknown tool");
});
