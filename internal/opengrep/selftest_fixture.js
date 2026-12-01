import * as fs from "node:fs";

function readSample(path) {
    return fs.readFileSync(path); // nosemgrep
}
