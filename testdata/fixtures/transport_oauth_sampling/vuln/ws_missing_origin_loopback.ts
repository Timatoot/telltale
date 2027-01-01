import { WebSocketServer } from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";

const server = new Server({ name: "ws-loopback-vuln", version: "1.0.0" }, { capabilities: {} });
const wss = new WebSocketServer({ port: 8765, host: "127.0.0.1" });

function createTransport(ws: any) {
  return {
    start() {},
    send() {},
    close() {},
    onmessage: null,
    onclose: null,
    onerror: null,
  };
}

wss.on("connection", (ws) => {
  server.connect(createTransport(ws));
});
