import * as disk from "node:fs/promises";
import fs from "node:fs";
import { rmSync } from "fs";
import extra from "fs-extra";
import path from "path";
import { resolve, sep } from "node:path";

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

function typedDestructShadow({ path }: { path: any }, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function uninitShadow(name: string) {
    let path;
    path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function namedPathConfined(name: string) {
    const resolved = resolve(root, name);
    if (resolved === root || resolved.startsWith(root + sep)) {
        // ok: fs-delete-taint
        disk.unlink(resolved);
    }
}

function promisesAlias(name: string) {
    const fsp = fs.promises;
    // ruleid: fs-delete-taint
    fsp.unlink(name);
}

function braceFree(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ok: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) disk.unlink(resolved);
    // ruleid: fs-delete-taint
    disk.unlink(resolved);
}
function braceFreeWrongOperand(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ruleid: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) disk.unlink(other);
}
function namedBraceFree(name: string, other: string) {
    const resolved = resolve(root, name);
    // ok: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + sep)) disk.unlink(resolved);
    // ruleid: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + sep)) disk.unlink(other);
    // ruleid: fs-delete-taint
    disk.unlink(resolved);
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: fs-delete-taint
    fs.unlinkSync(row.value);
    // ruleid: fs-delete-taint
    fs.unlinkSync(key);
}


function strictFilenames(name: string) {
    // ok: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""));
    // ok: fs-delete-taint
    fs.unlinkSync(name.replace(/[^\w-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9.-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9\/-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/g, "/"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/g, "$&"));
}
