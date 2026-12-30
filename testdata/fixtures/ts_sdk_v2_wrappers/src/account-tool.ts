export function buildAccountTool(accountManager: any, request: any, inputSchema: any, handler: any) {
  const registeredSchema = inputSchema;
  const callback = async (args: any, ctx: any) => {
    const resolved = accountManager.resolve({ header: request.headers.get("x-account") });
    if (resolved.error) return resolved.error;
    return handler(args, resolved.accountId, ctx);
  };
  return { inputSchema: registeredSchema, callback };
}
