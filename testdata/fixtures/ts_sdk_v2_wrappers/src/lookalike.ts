export class Server {
  registerTool(name: string, config: any, cb: any) {
    return cb;
  }

  connect() {
    return true;
  }
}

const server = new Server();
server.connect();
