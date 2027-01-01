import { WebSocketServer } from "ws";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";

const server = new Server({ name: "ws-wildcard-benign", version: "1.0.0" }, { capabilities: {} });
const allowedOrigins = ["http://localhost:3000"];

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

const wss = new WebSocketServer({
  port: 8765,
  host: "0.0.0.0",
  verifyClient: (info, cb) => {
    if (!allowedOrigins.includes(info.req.headers.origin)) return cb(false);
    cb(true);
  },
});

wss.on("connection", (ws) => {
  server.connect(createTransport(ws));
});
