import { WebSocketServer } from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";

const server = new Server({ name: "ws-loopback-benign", version: "1.0.0" }, { capabilities: {} });
const allowedOrigins = ["http://localhost:3000"];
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

wss.on("connection", (ws, req) => {
  if (!allowedOrigins.includes(req.headers.origin)) return;
  server.connect(createTransport(ws));
});
