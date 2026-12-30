import { createCloudflareMcpHandler } from "./server.js";

export function createAuthenticatedMcpApp(options: any) {
  const { scopes, ...serverOptions } = options;
  return createMcpAppFoundation(serverOptions, true);
}

function createMcpAppFoundation({ serverId, ...serverOptions }: any, requireAuth: boolean) {
  return createCloudflareMcpHandler({ ...serverOptions, requireAuth });
}
