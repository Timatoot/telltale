import * as fs from "node:fs";

export function readSample(filename: string) {
    return fs.readFileSync(filename);
}
