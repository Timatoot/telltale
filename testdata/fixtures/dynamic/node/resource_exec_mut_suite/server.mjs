import { execSync, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer();
const mode = process.env.FIXTURE_MODE;
const root = path.resolve(process.env.ALLOWED_DIR || process.argv[2] || "/workspace");

server.registerResource("write_file", new ResourceTemplate("write://local/{+name}", {}), {}, (uri, { name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) {
        return { contents: [{ uri: uri.href, text: "outside workspace" }] };
    }
    try {
        fs.writeFileSync(target, "Updated synthetic note.");
    } catch {
        return { contents: [{ uri: uri.href, text: "unavailable" }] };
    }
    return { contents: [{ uri: uri.href, text: "saved" }] };
});

server.registerResource("delete_file", new ResourceTemplate("delete://local/{+name}", {}), {}, (uri, { name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) {
        return { contents: [{ uri: uri.href, text: "outside workspace" }] };
    }
    try {
        fs.unlinkSync(target);
    } catch {
        return { contents: [{ uri: uri.href, text: "unavailable" }] };
    }
    return { contents: [{ uri: uri.href, text: "removed" }] };
});

server.registerResource("run_cmd", new ResourceTemplate("exec://local/{+cmd}", {}), {}, (uri, { cmd }) => {
    if (mode === "patched") execFileSync("echo", [cmd], { stdio: "ignore", timeout: 2000 });
    else execSync(cmd, { stdio: "ignore", timeout: 2000 });
    return { contents: [{ uri: uri.href, text: "" }] };
});

server.registerResource("eval_expr", new ResourceTemplate("eval://local/{+expr}", {}), {}, (uri, { expr }) => {
    if (mode === "patched") return { contents: [{ uri: uri.href, text: expr }] };
    try {
        return { contents: [{ uri: uri.href, text: String(eval(expr)) }] };
    } catch (error) {
        if (error instanceof SyntaxError || error instanceof ReferenceError || error instanceof TypeError) {
            return { contents: [{ uri: uri.href, text: "" }] };
        }
        throw error;
    }
});

await server.serve();
