import cors from "cors";
import express from "express";
import { requireAuth } from "./auth.js";
import { mcpRouter } from "./routes.js";

export const app = express();
app.use(cors({ origin: ["https://app.fixture.invalid"], credentials: true }));
app.use(requireAuth);
app.use("/mcp", mcpRouter);
