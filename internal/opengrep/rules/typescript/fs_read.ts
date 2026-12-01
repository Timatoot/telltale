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

import path from "node:path";
import { promises as fsp } from "fs";
import { readFile as read } from "fs/promises";
const root = "/workspace";

export async function readImported(args: { path: string }) {
    // ruleid: fs-read
    return read(args.path);
}

server.registerTool("list", {}, async ({ path: directory }) => {
    // ruleid: fs-read
    return fsp.readdir(directory);
});

server.tool("stream", ({ path }) =>
    // ruleid: fs-read
    fs.createReadStream(path)
);

function confinedRelative(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const relative = path.relative(root, resolved);
    if (relative.startsWith("..") || path.isAbsolute(relative)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(resolved);
}

function confinedPrefix(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ok: fs-read
        return fs.readFileSync(resolved);
    }
}

function siblingPrefix(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    if (resolved.startsWith(root)) {
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}

function wrongFile(args: { path: string, other: string }) {
    const resolved = path.resolve(root, args.path);
    const relative = path.relative(root, resolved);
    if (relative.startsWith("..") || path.isAbsolute(relative)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(args.other);
}

function incompleteGuard(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..")) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function checkedComponents(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) return;
    // ok: fs-read
    return fs.readFileSync(resolved);
}

function checkedElse(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        return "";
    } else {
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}

function untrustedRoot(args: { path: string, root: string }) {
    const base = args.root;
    const resolved = path.resolve(base, args.path);
    if (resolved === base || resolved.startsWith(base + path.sep)) {
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}

function conditionalExit(args: { path: string, strict: boolean }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
        if (args.strict) throw new Error();
    }
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function lookalike(path: PathLike, args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function transformedAfterCheck(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(transform(resolved));
}

async function readChecked(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-read
    const data = await fsp.readFile(resolved);
    return data;
}

function localLookalike(args: { path: string }) {
    const path = customPath;
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function shadowedResult(args: { path: string, other: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    if (args.other) {
        const resolved = args.other;
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}
