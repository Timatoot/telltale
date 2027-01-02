import { z } from "zod";

export const runSchema = z.object({
  cmd: z.string().describe("Argument to echo."),
  count: z.number().describe("Retry count."),
});

export const urlSchema = z.object({
  url: z.string().describe("Target URL."),
});
