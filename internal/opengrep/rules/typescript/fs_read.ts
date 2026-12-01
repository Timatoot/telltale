import * as fs from "node:fs";

function readNote(path: string) {
    const filename = path;
    // ruleid: fs-read
    return fs.readFileSync(filename, "utf8");
}

function readCatalog(encoding: BufferEncoding) {
    // ok: fs-read
    return fs.readFileSync("catalog.txt", encoding);
}
