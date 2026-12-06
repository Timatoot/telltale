import fs from "node:fs";
import path from "node:path";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer();
const mode = process.env.FIXTURE_MODE;
const root = path.resolve(process.argv[2] || "/workspace");

server.registerResource("summary", "fixture://catalog/summary", {}, (uri) => ({
    contents: [{ uri: uri.href, text: "Sample catalog" }],
}));

server.registerResource("item", new ResourceTemplate("fixture://catalog/items/{+name}", {}), {},
    async (uri, { name }) => {
        if (name !== "sample/notes") throw Error("unknown catalog item");
        return { contents: [{ uri: uri.href, blob: Buffer.from("Sample notes").toString("base64") }] };
    });

server.registerResource("read_reserved", new ResourceTemplate("file://{+name}", {}), {}, (uri, { name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) {
        return { contents: [{ uri: uri.href, text: "" }] };
    }
    let data;
    try {
        data = fs.readFileSync(target);
    } catch {
        return { contents: [{ uri: uri.href, text: "" }] };
    }
    const block = mode === "base64" ? { blob: data.toString("base64") } : { text: data.toString("utf8") };
    return { contents: [{ uri: uri.href, ...block }] };
});

server.registerResource("read_simple", new ResourceTemplate("sample://{name}", {}), {}, (uri, { name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) {
        return { contents: [{ uri: uri.href, text: "" }] };
    }
    let data;
    try {
        data = fs.readFileSync(target);
    } catch {
        return { contents: [{ uri: uri.href, text: "" }] };
    }
    const block = mode === "base64" ? { blob: data.toString("base64") } : { text: data.toString("utf8") };
    return { contents: [{ uri: uri.href, ...block }] };
});

await server.serve();
