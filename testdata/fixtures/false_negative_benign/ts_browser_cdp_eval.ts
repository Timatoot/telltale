import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const ALLOWED_SNIPPETS = new Set(["document.title", "1 + 1"]);
const ALLOWED_URLS = new Set(["https://example.invalid/"]);

const server = new McpServer({ name: "browser-tools", version: "1.0.0" });

server.tool(
  "run_browser_script",
  { code: z.string(), tabId: z.number(), url: z.string() },
  async (input: any) => {
    const code = input.code;
    const tabId = input.tabId;
    const page: any = (globalThis as any).page;
    const chrome: any = (globalThis as any).chrome;
    const snippet = ALLOWED_SNIPPETS.has(code) ? code : "document.title";
    void snippet;
    await page.evaluate(() => document.title);
    await page.evaluate("document.title");
    await chrome.debugger.sendCommand(tabId, "Runtime.evaluate", {
      expression: "1 + 1",
    });
    await chrome.scripting.executeScript({
      target: { tabId },
      func: () => document.title,
      args: [],
    });
    const url = ALLOWED_URLS.has(input.url) ? input.url : "https://example.invalid/";
    await page.goto(url);
    await page.goto("https://example.invalid/");
    return { content: [{ type: "text", text: "done" }] };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
