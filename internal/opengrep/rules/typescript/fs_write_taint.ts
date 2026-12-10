import fs from "fs";
import { promises } from "fs";
import { promises as files } from "node:fs";
import { copyFile as copy } from "node:fs/promises";
import extra from "fs-extra";
import * as path from "node:path";
import { resolve, relative, isAbsolute, sep } from "node:path";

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

function promisesAlias(name: string) {
    const fsp = fs.promises;
    // ruleid: fs-write-taint
    fsp.writeFile(name, "");
    const { writeFile } = fs.promises;
    // ruleid: fs-write-taint
    writeFile(name, "");
}

function namedPathConfined(name: string) {
    const resolved = resolve(root, name);
    const rel = relative(root, resolved);
    if (rel.startsWith("..") || isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(resolved, "");
}

function typedDestructShadow({ path }: { path: any }, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function uninitShadow(name: string) {
    let path;
    path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function braceFreeWrite(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ok: fs-write-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) fs.writeFileSync(resolved, "");
    // ruleid: fs-write-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) fs.writeFileSync(other, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(resolved, "");
}

function namedBraceFreeWrite(name: string, other: string) {
    const resolved = resolve(root, name);
    // ok: fs-write-taint
    if (resolved === root || resolved.startsWith(root + sep)) fs.writeFileSync(resolved, "");
    // ruleid: fs-write-taint
    if (resolved === root || resolved.startsWith(root + sep)) fs.writeFileSync(other, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(resolved, "");
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: fs-write-taint
    fs.writeFileSync(row.value, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(key, "");
}


function strictFilenames(name: string) {
    // ok: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""), "");
    // ok: fs-write-taint
    fs.writeFileSync(name.replace(/[^\w-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9\/-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/g, "/"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/g, "$&"), "");
}

import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";

function realpathWriteConfined(name: string) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

async function realpathWritePromisesConfined(name: string) {
    const realRoot = await fs.promises.realpath(root);
    const real = await fs.promises.realpath(path.resolve(root, name));
    const rel = path.relative(realRoot, real);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    await fs.promises.writeFile(real, "data");
}

async function realpathWriteNamedConfined(name: string) {
    const realRoot = await realpath(root);
    const real = await realpath(resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + sep)) {
        // ok: fs-write-taint
        await files.writeFile(real, "data");
    }
}

function realpathWriteNoSep(name: string) {
    const realRoot = realpathSync(root);
    const real = realpathSync(path.resolve(root, name));
    if (!real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-write-taint
    fs.writeFileSync(real, "data");
}

const moduleRealRoot = "/workspace";

async function realpathWriteAsyncShadowRoot(moduleRealRoot: string, name: string) {
    const real = await fs.promises.realpath(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    await fs.promises.writeFile(real, "data");
}

function realpathWriteLocalShadowRoot(base: string, name: string) {
    const moduleRealRoot = fs.realpathSync(base);
    const real = fs.realpathSync(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    fs.writeFileSync(real, "data");
}
