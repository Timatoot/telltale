import * as fastmcp from "fastmcp";
import { createTimeTool } from "./tools/time.js";
import { createWeatherTool } from "./tools/weather.js";

function registerTools(server: fastmcp.FastMCP) {
  const tools = [createWeatherTool(), createTimeTool()];

  for (const tool of tools) {
    server.addTool(tool);
  }
}

const server = new fastmcp.FastMCP({
  name: "my-mcp-server",
  version: "1.0.0",
});

registerTools(server);

await server.start({
  transportType: "stdio",
});
