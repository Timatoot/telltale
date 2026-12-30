import { McpServer } from "@modelcontextprotocol/core";
import { createRegistrationContext } from "./context.js";

export function createCloudflareMcpHandler(options: any) {
  const { handler: handlerOptions = {}, ...factoryOptions } = options;
  return createCloudflareMcpServerFactory(factoryOptions);
}

function createCloudflareMcpServerFactory(options: any) {
  return (request: any, env: any, ctx: any) => {
    const server = new McpServer({ name: "options", version: "1" });
    const context = createRegistrationContext({ request }, server, {});
    return options.register(context);
  };
}
