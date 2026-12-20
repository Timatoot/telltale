import * as fs from "node:fs";
import * as path from "node:path";
import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";
import { resolve, relative, isAbsolute, sep, join } from "node:path";

const ROOT = "/workspace";

function prefixCollisionResolve(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function prefixCollisionRealpath(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    // ruleid: fs-weak-guard-prefix-collision
    if (!real.startsWith(realRoot)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function safeRealpathSync(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const resolved = path.resolve(ROOT, name);
    const real = fs.realpathSync(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function safeLexicalPlusRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fs.promises.realpath(ROOT);
    const real = await fs.promises.realpath(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await fs.promises.readFile(real, "utf8");
}

function safeNonPathStartsWith(url: string, prefix: string) {
    // ok: fs-weak-guard-prefix-collision
    if (url.startsWith(prefix)) {
        return url;
    }
    return "";
}

function safeRealpathSyncNamed(name: string) {
    const realRoot = realpathSync(ROOT);
    const real = realpathSync(resolve(ROOT, name));
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function unusedRelativeCheck(name: string) {
    const resolved = path.resolve(ROOT, name);
    const rel = path.relative(ROOT, resolved);
    // ruleid: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    return fs.readFileSync(resolved);
}
function checkedRelativeAfterPrefix(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const rel = path.relative(ROOT, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    return fs.readFileSync(resolved);
}

function prefixBeforeRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}
function prefixBeforeUnusedRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(resolved);
}

function prefixBeforeInlineRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";
import { promises as fsPromisesNamed } from "node:fs";
import { promises } from "node:fs";

const fsp = fs.promises;

function rev12InlineArgAfterLexical(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const real = fs.realpathSync(path.resolve(ROOT, name));
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function rev12LetSplitAssignFsp(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    let real: string;
    real = await fsp.realpath(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await fsp.readFile(real, "utf8");
}

function rev12ImportAliasRps(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = rps(ROOT);
    const real = rps(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function rev12ImportAliasAsync(name: string) {
    const resolved = resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + sep)) {
        throw new Error("outside root");
    }
    const realRoot = await rpAsync(ROOT);
    let real = await rpAsync(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return await fsPromisesNamed.readFile(real, "utf8");
}

async function rev12PlainPromisesImport(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await promises.realpath(ROOT);
    const real = await promises.realpath(resolved);
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await promises.readFile(real, "utf8");
}

function rev12CallbackForm(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        // ok: fs-weak-guard-prefix-collision
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

function rev12CallbackUnsafePrefix(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        // ruleid: fs-weak-guard-prefix-collision
        if (!real.startsWith(realRoot)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

// Adversarial controls for REV-12 weak-guard silencing:

function rev12AdvNamedCallbackPrefixOnly(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        // ruleid: fs-weak-guard-prefix-collision
        if (!real.startsWith(realRoot)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    };
    fs.realpath(resolved, onReal);
}

// Additional REV-12 positive forms:

async function rev12PrefixBeforeFspRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const realRoot = await fsp.realpath(ROOT);
    let real;
    real = await fsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return await fsp.readFile(real, "utf8");
}
