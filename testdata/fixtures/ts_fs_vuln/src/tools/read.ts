import * as fs from "node:fs";

export function hasSample({ path: filename }: { path: string }) {
    const sample = fs.readFileSync(filename); // nosemgrep
    return { content: [{ type: "text" as const, text: String(sample.length > 0) }] };
}
