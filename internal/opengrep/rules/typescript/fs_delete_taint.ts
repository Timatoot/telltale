import * as disk from "node:fs/promises";
import { rmSync } from "fs";
import extra from "fs-extra";
import path from "path";

const root = "/workspace";
const clean = ({ name }) => {
    // ruleid: fs-delete-taint
    disk.unlink(name);
    // ruleid: fs-delete-taint
    rmSync(name);
    // ruleid: fs-delete-taint
    disk.rmdir(name);
    // ruleid: fs-delete-taint
    extra.removeSync(name);
    // ruleid: fs-delete-taint
    extra.emptyDir(name);
    // ok: fs-delete-taint
    disk.rm("notes", { recursive: name });
    // ok: fs-delete-taint
    other.remove(name);
};
function confined(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ok: fs-delete-taint
        disk.rm(resolved);
        // ruleid: fs-delete-taint
        disk.rm(name);
    }
    // ruleid: fs-delete-taint
    disk.rm(resolved);
}
function prefix(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved.startsWith(root)) {
        // ruleid: fs-delete-taint
        disk.rm(resolved);
    }
}

function shadowedPath(path: any, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function shadowedLocal(name: string) {
    const path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}
