import cors from "cors";
import express from "express";
import { mcpRouter } from "./routes.js";

export const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use("/mcp", mcpRouter);
