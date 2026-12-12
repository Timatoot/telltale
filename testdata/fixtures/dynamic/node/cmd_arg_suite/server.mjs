import { spawnSync } from "node:child_process";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const app = new McpServer();
const mode = process.env.FIXTURE_MODE;

app.registerTool("git_diff", {
    description: "Show synthetic git diff output.",
    inputSchema: z.object({ ref: z.string() }),
}, ({ ref }) => {
    const proc = mode === "patched"
        ? spawnSync("git", ["diff", "--", ref], { encoding: "utf8", timeout: 2000 })
        : spawnSync("git", ["diff", ref], { encoding: "utf8", timeout: 2000 });
    return proc.stdout || "";
});

app.registerTool("tar_pack", {
    description: "Pack a synthetic workspace entry with tar.",
    inputSchema: z.object({ entry: z.string() }),
}, ({ entry }) => {
    const proc = mode === "patched"
        ? spawnSync("tar", ["-cf", "/dev/null", "--", entry], { encoding: "utf8", timeout: 2000 })
        : spawnSync("tar", ["-cf", "/dev/null", entry], { encoding: "utf8", timeout: 2000 });
    return (proc.stdout || "") + (proc.stderr || "");
});

app.registerTool("find_entries", {
    description: "Find synthetic entries inside the workspace.",
    inputSchema: z.object({ expr: z.string() }),
}, ({ expr }) => {
    const parts = expr.split(" ").filter(Boolean);
    if (mode === "patched" && parts.some(part => part.startsWith("-"))) {
        return "";
    }
    const proc = spawnSync("find", ["/workspace", ...parts], { encoding: "utf8", timeout: 2000 });
    return proc.stdout || "";
});

app.registerTool("find_single", {
    description: "Find synthetic entries with a single find argv element.",
    inputSchema: z.object({ expr: z.string() }),
}, ({ expr }) => {
    if (mode === "patched" && expr.startsWith("-")) {
        return "";
    }
    const proc = spawnSync("find", ["/workspace", expr], { encoding: "utf8", timeout: 2000 });
    return proc.stdout || "";
});

app.registerResource("git_config", new ResourceTemplate("git://config/{+opt}", {}), {}, (uri, { opt }) => {
    const proc = mode === "patched"
        ? spawnSync("git", ["config", "--list", "--", opt], { encoding: "utf8", timeout: 2000 })
        : spawnSync("git", ["config", "--list", opt], { encoding: "utf8", timeout: 2000 });
    return { contents: [{ uri: uri.href, text: proc.stdout || "" }] };
});

app.registerTool("git_safe", {
    description: "Show synthetic git diff with an end-of-options separator.",
    inputSchema: z.object({ ref: z.string() }),
}, ({ ref }) => {
    return spawnSync("git", ["diff", "--", ref], { encoding: "utf8", timeout: 2000 }).stdout || "";
});

app.registerTool("find_safe", {
    description: "Find a synthetic entry after rejecting leading dashes.",
    inputSchema: z.object({ expr: z.string() }),
}, ({ expr }) => {
    if (expr.startsWith("-")) {
        return "";
    }
    return spawnSync("find", ["/workspace", expr], { encoding: "utf8", timeout: 2000 }).stdout || "";
});

await app.serve();
