import { McpServer } from "@modelcontextprotocol/core";
import { buildAccountTool } from "./account-tool.js";

export interface ToolRegistrationConfig {
  description?: string;
  inputSchema?: any;
  annotations?: any;
}

export interface McpRegistrationContext<Env> {
  registerTool(name: string, config: ToolRegistrationConfig, handler: any): any;
  accountTool(name: string, config: ToolRegistrationConfig, handler: any): any;
}

export function createRegistrationContext<Env>(
  seed: any,
  server: McpServer,
  { accountManager, metrics, userId }: any,
): McpRegistrationContext<Env> {
  const recordError = (error: unknown) => reportError(error);
  const registerTool = (name: string, config: ToolRegistrationConfig, callback: any) =>
    server.registerTool(name, config, trackTool(name, callback, metrics, userId, recordError));
  const accountTool = (name: string, config: ToolRegistrationConfig, handler: any) => {
    const { inputSchema, callback } = buildAccountTool(accountManager, seed.request, config.inputSchema, handler);
    return registerTool(name, { ...config, inputSchema }, callback);
  };
  return { ...seed, registerTool, accountTool, recordError };
}

function reportError(error: unknown) {
  return error;
}

function trackTool(name: string, callback: any, metrics: any, userId: string, recordError: any) {
  const invoke = callback as unknown as (...args: unknown[]) => unknown;
  return async (...args: unknown[]) => {
    try {
      const result = await invoke(...args);
      metrics?.logEvent({ toolName: name, userId });
      return result;
    } catch (error) {
      recordError(error);
      throw error;
    }
  };
}
