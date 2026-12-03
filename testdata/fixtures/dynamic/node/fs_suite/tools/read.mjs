import * as fs from "node:fs";
import * as paths from "node:path";

const root = paths.resolve(process.argv[2] ?? "/workspace");
const mode = process.env.FIXTURE_MODE;

export function hasSample({ path }) {
    if (typeof path !== "string") throw Error("expected synthesized string");
    if (mode === "error") throw Error("catalog unavailable");
    const candidate = paths.resolve(root, path);
    if (mode === "patched") {
        const relative = paths.relative(root, candidate);
        if (relative === ".." || relative.startsWith("../") || paths.isAbsolute(relative)) return "";
    }
    let data;
    try {
        data = fs.readFileSync(candidate);
    } catch (error) {
        if (error.code === "ENOENT" || error.code === "EISDIR" || error.code === "EACCES") return "";
        throw error;
    }
    return data.toString(mode === "base64" ? "base64" : "utf8");
}
