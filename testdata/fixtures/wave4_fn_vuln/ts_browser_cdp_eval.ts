import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";

type Target = { tabId: number };

function buildPageScript(code: string): string {
  return `(async () => { ${code} })()`;
}
function buildCdpScript(code: string): string {
  return `(async () => { ${code} })()`;
}
function buildExecScript(code: string): string {
  return buildPageScript(code);
}
async function executeInElectron(javascriptCode: string, target: Target): Promise<void> {
  await (globalThis as any).electronBridge?.execute(javascriptCode, target.tabId);
}

const server = new McpServer({ name: "browser-tools", version: "1.0.0" });

server.tool(
  "run_browser_script",
  { code: z.string(), tabId: z.number(), html: z.string() },
  async (input: any) => {
    const code = input.code;
    const tabId = input.tabId;
    const page: any = (globalThis as any).page;
    const chrome: any = (globalThis as any).chrome;
    const wrappedCode = buildCdpScript(code);

    await page.evaluate(`(async () => { ${code} })()`);
    await page.evaluate(buildExecScript(code));
    await executeInElectron(code, { tabId });
    await chrome.scripting.executeScript({
      target: { tabId },
      func: async (s) => await eval(s),
      args: [buildPageScript(code)],
    });
    await chrome.debugger.sendCommand(tabId, "Runtime.evaluate", {
      expression: wrappedCode,
    });
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "preview-"));
    const tempHtmlPath = path.join(dir, "index.html");
    await fs.writeFile(tempHtmlPath, input.html);
    await page.goto(`file://${tempHtmlPath}`);
    return { content: [{ type: "text", text: "done" }] };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
