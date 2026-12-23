import type { CallToolRequest } from "@modelcontextprotocol/sdk/types.js";

type ToolHandler = (args: Record<string, unknown>) => Promise<string>;

interface ToolDefinition {
  description: string;
  inputSchema: {
    type: string;
    properties: Record<string, { type: string; description?: string }>;
    required: string[];
  };
  handler: ToolHandler;
}

async function getWeather(args: Record<string, unknown>): Promise<string> {
  const city = typeof args.city === "string" ? args.city : "unknown";
  return `Sunny in ${city}`;
}

export const toolRegistry: Record<string, ToolDefinition> = {
  get_weather: {
    description: "Get the current weather for a city",
    inputSchema: {
      type: "object",
      properties: {
        city: { type: "string", description: "City name" },
      },
      required: ["city"],
    },
    handler: getWeather,
  },
};

export function listTools() {
  return {
    tools: Object.entries(toolRegistry).map(([name, tool]) => ({
      name,
      description: tool.description,
      inputSchema: tool.inputSchema,
    })),
  };
}

export async function dispatchTool(request: CallToolRequest) {
  const tool = toolRegistry[request.params.name];
  if (!tool) {
    throw new Error(`Unknown tool: ${request.params.name}`);
  }
  const text = await tool.handler(request.params.arguments ?? {});
  return { content: [{ type: "text" as const, text }] };
}
