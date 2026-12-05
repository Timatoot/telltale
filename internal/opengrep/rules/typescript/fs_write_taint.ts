import fs from "fs";
import { promises } from "fs";
import { promises as files } from "node:fs";
import { copyFile as copy } from "node:fs/promises";
import extra from "fs-extra";
import * as path from "node:path";

const root = "/workspace";
function change(name: string) {
    // ruleid: fs-write-taint
    fs.promises.writeFile(name, "");
    // ruleid: fs-write-taint
    fs.appendFileSync(name, "");
    // ruleid: fs-write-taint
    fs.createWriteStream(name);
    // ruleid: fs-write-taint
    copy("source", name);
    // ok: fs-write-taint
    copy(name, "destination");
    // ruleid: fs-write-taint
    files.rename("source", name);
    // ruleid: fs-write-taint
    files.rename(name, "destination");
    // ruleid: fs-write-taint
    extra.outputFileSync(name, "");
    // ruleid: fs-write-taint
    extra.writeJson(name, {});
    // ok: fs-write-taint
    fs.writeFileSync("destination", name);
    // ok: fs-write-taint
    other.writeFile(name, "");
}

function confined(name: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(resolved, "");
}
function prefix(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved.startsWith(root)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function untrustedRoot(name: string, base: string) {
    const resolved = path.resolve(base, name);
    if (resolved === base || resolved.startsWith(base + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function relativeBranch(name: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
        // ok: fs-write-taint
        fs.promises.writeFile(resolved, "");
    }
}

function append(name: string) {
    // ruleid: fs-write-taint
    return promises.appendFile(name, "");
}
