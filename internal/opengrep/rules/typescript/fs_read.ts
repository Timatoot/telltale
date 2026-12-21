import * as fs from "node:fs";
import crypto from "node:crypto";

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

function letShadowLookalike(args: { path: string }) {
    let path = customPath;
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function varShadowLookalike(args: { path: string }) {
    var path = customPath;
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

const destructShadow = ({ path, file }: { path: any, file: string }) => {
    const resolved = path.resolve(root, file);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
};

const destructAliasShadow = ({ p: path, file }: { p: any, file: string }) => {
    const resolved = path.resolve(root, file);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
};

const destructNonShadow = ({ path: filePath }: { path: string }) => {
    const resolved = path.resolve(root, filePath);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(resolved);
};

function emptyRootLiteral(args: { path: string }) {
    const base = "";
    const resolved = path.resolve(base, args.path);
    if (resolved === base || resolved.startsWith(base + path.sep)) {
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}

function slashRootLiteral(args: { path: string }) {
    const base = "/";
    const resolved = path.resolve(base, args.path);
    if (resolved === base || resolved.startsWith(base + path.sep)) {
        // ruleid: fs-read
        return fs.readFileSync(resolved);
    }
}

function benignInlineReturnObj(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return { content: [{ type: "text", text: fs.readFileSync(resolved, "utf8") }] };
}

function benignMultiStmtPositive(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ok: fs-read
        const data = fs.readFileSync(resolved, "utf8");
        return { content: [{ type: "text", text: data }] };
    }
}

import { resolve, relative, isAbsolute } from "node:path";
function benignNamedPathImport(args: { path: string }) {
    const resolved = resolve(root, args.path);
    const rel = relative(root, resolved);
    if (rel.startsWith("..") || isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(resolved);
}

import { promises } from "node:fs";
import { openSync, constants } from "node:fs";
import fspDefault from "node:fs/promises";
const fspLocal = fs.promises;

async function additionalReadSinks(args: { path: string }, callback: any) {
    // ruleid: fs-read
    await promises.readFile(args.path);
    // ruleid: fs-read
    await fspLocal.readFile(args.path);
    // ruleid: fs-read
    fs.open(args.path, (err, fd) => {});
    // ruleid: fs-read
    fs.open(args.path, callback);
    // ruleid: fs-read
    fs.openSync(args.path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    // ruleid: fs-read
    openSync(args.path, constants.O_RDONLY);
    // ruleid: fs-read
    await fspDefault.open(args.path, fs.constants.O_RDONLY);
    // ok: fs-read
    fs.openSync(args.path, fs.constants.O_WRONLY | fs.constants.O_CREAT);
}

const { readFile: destructRead, open: destructOpen } = fs.promises;
async function destructuredPromisesRead(args: { path: string }) {
    // ruleid: fs-read
    await destructRead(args.path, "utf8");
    // ruleid: fs-read
    await destructOpen(args.path, "r");
    // ok: fs-read
    await destructOpen(args.path, "w");
}

function traversalRootLiteral(args: { path: string }) {
    const base = path.resolve("/workspace/..");
    const resolved = path.resolve(base, args.path);
    const rel = path.relative(base, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(resolved);
}

function resourceContents(name: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return { contents: [{ uri: "file://fixture", text: fs.readFileSync(resolved, "utf8") }] };
}
function resourceWrongOperand(name: string, other: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ruleid: fs-read
    return { contents: [{ uri: "file://fixture", text: fs.readFileSync(other, "utf8") }] };
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: fs-read
    fs.readFileSync(row.value);
    // ruleid: fs-read
    fs.readFileSync(key);
}


function multiArgLookup(tenant: string, key: string) {
    const row = db.prepare("SELECT value FROM records WHERE tenant = ? AND id = ?").get(tenant, key);
    // ok: fs-read
    fs.readFileSync(row.value);
    const direct = db.get("SELECT value FROM records WHERE tenant = ? AND id = ?", tenant, key);
    // ok: fs-read
    fs.readFileSync(direct.value);
    // ruleid: fs-read
    fs.readFileSync(key);
}


function strictFilenames(name: string) {
    // ok: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""));
    // ok: fs-read
    fs.readFileSync(name.replace(/[^\w-]+/g, "-"));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-"));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9-]+/, "-"));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9\/-]+/g, "-"));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9-]+/g, "/"));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9-]+/g, "$&"));
}

import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";

function realpathSyncConfined(args: { path: string }) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, args.path);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ok: fs-read
    return fs.readFileSync(real, "utf8");
}

function realpathSyncRelative(args: { path: string }) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, args.path));
    const rel = path.relative(realRoot, real);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error("outside root");
    }
    // ok: fs-read
    return fs.readFileSync(real, "utf8");
}

async function realpathPromisesConfined(args: { path: string }) {
    const resolved = path.resolve(root, args.path);
    if (resolved !== root && !resolved.startsWith(root + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fs.promises.realpath(root);
    const real = await fs.promises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ok: fs-read
    return await fs.promises.readFile(real, "utf8");
}

async function realpathNamedConfined(args: { path: string }) {
    const realRoot = await realpath(root);
    const real = await realpath(resolve(root, args.path));
    const rel = relative(realRoot, real);
    if (rel.startsWith("..") || isAbsolute(rel)) {
        throw new Error("outside root");
    }
    // ok: fs-read
    return await fsp.readFile(real, "utf8");
}

function realpathSyncNoSep(args: { path: string }) {
    const realRoot = realpathSync(root);
    const real = realpathSync(path.resolve(root, args.path));
    if (!real.startsWith(realRoot)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

function realpathUntrustedRoot(args: { path: string }, base: string) {
    const realRoot = fs.realpathSync(base);
    const real = fs.realpathSync(path.resolve(base, args.path));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

function realpathWrongVar(args: { path: string, other: string }) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, args.path));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(args.other, "utf8");
}

const moduleRealRoot = "/workspace";

async function realpathAsyncShadowRoot(moduleRealRoot: string, name: string) {
    const real = await fs.promises.realpath(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return await fs.promises.readFile(real, "utf8");
}

function realpathLocalShadowRoot(args: { base: string, path: string }) {
    const moduleRealRoot = fs.realpathSync(args.base);
    const real = fs.realpathSync(path.resolve(moduleRealRoot, args.path));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

const realpathTypedDestructShadow = ({ moduleRealRoot, file }: { moduleRealRoot: string, file: string }) => {
    const real = fs.realpathSync(path.resolve(moduleRealRoot, file));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
};

function realpathUntrustedResolveRoot(args: { path: string }) {
    const untrustedRoot = untrusted.resolve("/workspace");
    const real = realpathSync(resolve(untrustedRoot, args.path));
    const rel = relative(untrustedRoot, real);
    if (rel.startsWith("..") || isAbsolute(rel)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

function realpathNamedLocalShadow(args: { path: string }) {
    const realpathSync = customRealpath;
    const realRoot = realpathSync(root);
    const real = realpathSync(resolve(root, args.path));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";

function rev12InlineRealpathRead(name: string) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real, "utf8");
}

async function rev12LetSplitAssignFspRead(name: string) {
    const realRoot = await fspLocal.realpath(root);
    const resolved = path.resolve(root, name);
    let real: string;
    real = await fspLocal.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await fspLocal.readFile(real, "utf8");
}

async function rev12VarTryCatchFspRead(name: string) {
    const realRoot = await fspLocal.realpath(root);
    var real: string;
    try {
        real = await fspLocal.realpath(path.resolve(root, name));
    } catch {
        throw new Error();
    }
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await fspLocal.readFile(real, "utf8");
}

function rev12ImportAliasRpsRead(name: string) {
    const realRoot = rps(root);
    const resolved = path.resolve(root, name);
    const real = rps(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real, "utf8");
}

async function rev12ImportAliasAsyncRead(name: string) {
    const realRoot = await rpAsync(root);
    const resolved = path.resolve(root, name);
    let real = await rpAsync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await fspLocal.readFile(real, "utf8");
}

async function rev12PlainPromisesRead(name: string) {
    const realRoot = await promises.realpath(root);
    const resolved = path.resolve(root, name);
    const real = await promises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await promises.readFile(real, "utf8");
}

function rev12CallbackRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function rev12NamedCallbackRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    };
    rpCb(resolved, onReal);
}

function rev12CallbackUncheckedRead(name: string, cb: any) {
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function rev12CallbackWrongVarRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        // ruleid: fs-read
        fs.readFile(resolved, "utf8", cb);
    });
}

function rev12CallbackReassignedRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        real = name;
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

async function rev12ShadowedFspRead(name: string, fake: any) {
    const fspLocal = fake;
    const realRoot = await fspLocal.realpath(root);
    let real;
    real = await fspLocal.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

// Adversarial controls for REV-12 taint sanitizers:
async function rev12AdvFakePromisesPropRead(name: string, fake: any) {
    const fspLocal = fake.promises;
    const realRoot = await fspLocal.realpath(root);
    const real = await fspLocal.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

async function rev12AdvLocalShadowBaseRootFspRead(args: { base: string; path: string }) {
    const root = args.base;
    const realRoot = await fspLocal.realpath(root);
    const real = await fspLocal.realpath(path.resolve(root, args.path));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return await fspLocal.readFile(real, "utf8");
}

const rev12AdvDestructShadowFspRead = async ({ root, name }: { root: string; name: string }) => {
    const realRoot = await fspLocal.realpath(root);
    const real = await fspLocal.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return await fspLocal.readFile(real, "utf8");
};

function rev12AdvCallbackUntrustedRootParamRead(root: string, name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function rev12AdvNamedCallbackUnrelatedArrowRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    };
    fs.realpath(path.resolve(root, name), onReal);
    otherApi(name, (err: any, real: string) => {
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function rev12AdvNamedCallbackReusedRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    };
    fs.realpath(path.resolve(root, name), onReal);
    otherApi(name, onReal);
}

function rev12AdvSplitShadowRpsRead(name: string, fake: any) {
    let rps;
    rps = fake;
    const realRoot = rps(root);
    const real = rps(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

// Additional REV-12 positive controls:
async function rev12PlainPromisesMcpReturn(name: string) {
    const realRoot = await promises.realpath(root);
    const real = await promises.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return { content: [{ type: "text", text: await promises.readFile(real, "utf8") }] };
}

function rev12CallbackOptsAndDeclRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), "utf8", (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function rev12FunctionDeclCallbackRead(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    function onReal(err: any, real: string) {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    }
    fs.realpath(path.resolve(root, name), onReal);
}

// REV-51: file-type .ext sanitizers and dot-allowing .replace() with same-segment literal prefix/suffix.
import { fileTypeFromBuffer, fileTypeFromFile } from "file-type";

async function rev51FileTypeReadSafe(buf: Buffer, name: string) {
    const ext1 = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ok: fs-read
    fs.readFileSync(path.join(root, `whatsapp_audio_${Date.now()}.${ext1}`));

    const detected = await fileTypeFromFile(name);
    const ext2 = detected?.ext || "bin";
    // ok: fs-read
    fs.readFileSync(path.join(root, `audio_${ext2}`));
}

async function rev51FileTypeReadUnsafe(buf: Buffer, name: string) {
    const detected = await fileTypeFromBuffer(buf);
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `${detected?.mime}`));
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `${detected?.ext || name}`));
    // ruleid: fs-read
    fs.readFileSync(name);
}

async function rev51FileTypeShadowRead(fileTypeFromBuffer: any, buf: Buffer) {
    const ext = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `audio_${ext}`));
}

function rev51DotReplaceReadSafe(name: string) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-read
    fs.readFileSync(path.join(root, `media_${clean}`));
    // ok: fs-read
    fs.readFileSync(path.join(root, `${clean}_${Date.now()}`));
    // ok: fs-read
    fs.readFileSync(path.join(root, "media_" + clean));
    // ok: fs-read
    fs.readFileSync(path.join(root, clean + ".txt"));
}

function rev51DotReplaceReadUnsafe(name: string, other: string) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ruleid: fs-read
    fs.readFileSync(path.join(root, clean));
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `${clean}`));
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `sub/${clean}`));
    // ruleid: fs-read
    fs.readFileSync(path.join(root, `${other}_${clean}`));
}

function digestRead(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("hex");
    // ok: fs-read
    return fs.readFileSync(digest, "utf8");
}

function digestSingleQuoteRead(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest('hex');
    // ok: fs-read
    return fs.readFileSync(digest, "utf8");
}

function rawDigestRead(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("base64");
    // ruleid: fs-read
    return fs.readFileSync(digest, "utf8");
}
