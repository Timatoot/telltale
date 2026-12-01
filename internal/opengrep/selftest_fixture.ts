import * as fs from "node:fs";

function readSample(path: string) {
    return fs.readFileSync(path); // nosemgrep
}
