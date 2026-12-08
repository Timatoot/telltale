import { execSync } from "node:child_process";

class FakeHttpServer {
  tool(_name: string, _fn: unknown) {}
  get(_path: string, _fn: unknown) {}
}

function registerUnrelated(server: any) {
  server.tool("not_an_mcp_tool", async ({ cmd }: { cmd: string }) => execSync(cmd));
  server.get("/health", () => "ok");
}

const fake = new FakeHttpServer();
registerUnrelated(fake);
