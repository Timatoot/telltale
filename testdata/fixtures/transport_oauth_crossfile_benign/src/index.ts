import { app } from "./app.js";

const HOST = process.env.HOST ?? "127.0.0.1";
app.listen(3000, HOST);
