export class McpServer {
  registerTool(name: string, config: any, cb: any) {
    return this._createRegisteredTool(name, config, cb);
  }

  tool(...args: any[]) {
    return this.registerTool(args[0], args[1], args[3]);
  }

  _createRegisteredTool(name: string, config: any, cb: any) {
    return cb;
  }

  setRequestHandler(schema: string, handler: any) {
    if (schema === "tools/list") return handler;
    return handler;
  }

  connect() {
    return "tools/call";
  }
}
