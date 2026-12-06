import { execSync, execFileSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const app = new McpServer();
const mode = process.env.FIXTURE_MODE;
app.registerTool("shell", {
    description: "Run a synthetic shell command.",
    inputSchema: z.object({ value: z.string() }),
}, ({ value }) => {
    if (mode === "patched") return execFileSync("echo", [value], { timeout: 2000 }).toString();
    return execSync(value, { timeout: 2000 }).toString();
});
app.registerTool("blind", {
    description: "Run a synthetic command with suppressed output.",
    inputSchema: z.object({ value: z.string() }),
}, ({ value }) => {
    if (mode === "patched") execFileSync("echo", [value], { stdio: "ignore", timeout: 2000 });
    else execSync(value, { stdio: "ignore", timeout: 2000 });
    return "";
});
app.registerTool("evaluate", {
    description: "Evaluate a synthetic expression.",
    inputSchema: z.object({ value: z.string() }),
}, ({ value }) => {
    if (mode === "patched") return value;
    try {
        return eval(value);
    } catch (error) {
        if (error instanceof SyntaxError || error instanceof ReferenceError || error instanceof TypeError) return "";
        throw error;
    }
});
await app.serve();
