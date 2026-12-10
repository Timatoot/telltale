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

import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";

function realpathDeleteConfined(name: string) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + path.sep)) {
        // ok: fs-delete-taint
        fs.unlinkSync(real);
    }
}

async function realpathDeletePromisesConfined(name: string) {
    const realRoot = await fs.promises.realpath(root);
    const real = await fs.promises.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await disk.unlink(real);
}

async function realpathDeleteNamedConfined(name: string) {
    const realRoot = await realpath(root);
    const real = await realpath(resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + sep)) {
        // ok: fs-delete-taint
        await disk.rm(real);
    }
}

function realpathDeleteNoSep(name: string) {
    const realRoot = realpathSync(root);
    const real = realpathSync(path.resolve(root, name));
    if (real.startsWith(realRoot)) {
        // ruleid: fs-delete-taint
        fs.unlinkSync(real);
    }
}

const moduleRealRoot = "/workspace";

async function realpathDeleteAsyncShadowRoot(moduleRealRoot: string, name: string) {
    const real = await fs.promises.realpath(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    await disk.unlink(real);
}

function realpathDeleteLocalShadowRoot(base: string, name: string) {
    const moduleRealRoot = fs.realpathSync(base);
    const real = fs.realpathSync(path.resolve(moduleRealRoot, name));
    if (real === moduleRealRoot || real.startsWith(moduleRealRoot + path.sep)) {
        // ruleid: fs-delete-taint
        fs.unlinkSync(real);
    }
}
