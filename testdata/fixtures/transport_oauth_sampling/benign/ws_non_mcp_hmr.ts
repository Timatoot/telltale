import { WebSocketServer } from "ws";

const wss = new WebSocketServer({ port: 24678 });
wss.on("connection", (ws) => {
  ws.send("reload");
});
