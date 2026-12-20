import * as fs from "node:fs";
import * as path from "node:path";
import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";
import { resolve, relative, isAbsolute, sep, join } from "node:path";

const ROOT = "/workspace";

function lexicalStartsWithOnly(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function lexicalRelativeOnly(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    const rel = path.relative(ROOT, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function lexicalRootOnlyRealpathStillWeak(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const resolved = path.resolve(realRoot, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== realRoot && !resolved.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function safeRealpathSync(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const resolved = path.resolve(ROOT, name);
    const real = fs.realpathSync(resolved);
    // ok: fs-weak-guard-lexical-only
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function safeLexicalPlusRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fs.promises.realpath(ROOT);
    const real = await fs.promises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await fs.promises.readFile(real, "utf8");
}

async function safeNamedRealpathRelative(name: string) {
    const realRoot = await realpath(ROOT);
    const real = await realpath(resolve(ROOT, name));
    // ok: fs-weak-guard-lexical-only
    const rel = relative(realRoot, real);
    if (rel.startsWith("..") || isAbsolute(rel)) {
        throw new Error("outside root");
    }
    return await fs.promises.readFile(real, "utf8");
}

function safeRealpathSyncNamed(name: string) {
    const realRoot = realpathSync(ROOT);
    const real = realpathSync(resolve(ROOT, name));
    // ok: fs-weak-guard-lexical-only
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function unusedRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    const real = fs.realpathSync(resolved);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error();
    return fs.readFileSync(resolved, "utf8");
}
function fakeRealpath(name: string, fake: any) {
    const resolved = path.resolve(ROOT, name);
    const real = fake.realpathSync(resolved);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error();
    return fs.readFileSync(resolved, "utf8");
}
function lateRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error();
    const result = fs.readFileSync(resolved, "utf8");
    const real = fs.realpathSync(resolved);
    return result;
}

function unusedRelativeCheck(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    const rel = path.relative(ROOT, resolved);
    if (!resolved.startsWith(ROOT)) throw new Error();
    return fs.readFileSync(resolved);
}
function checkedRelativeAfterPrefix(name: string) {
    const resolved = path.resolve(ROOT, name);
    if (!resolved.startsWith(ROOT)) throw new Error();
    // ruleid: fs-weak-guard-lexical-only
    const rel = path.relative(ROOT, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    return fs.readFileSync(resolved);
}

function rawReadBeforeCanonicalGuard(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error();
    fs.readFileSync(resolved);
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}

function fakeCanonicalProof(name: string, fake: any) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error();
    const realRoot = fake.realpathSync(ROOT);
    const real = fake.realpathSync(resolved);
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
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const real = fs.realpathSync(path.resolve(ROOT, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function rev12LetSplitAssignFsp(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    let real: string;
    real = await fsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await fsp.readFile(real, "utf8");
}

async function rev12VarFspTryCatch(name: string) {
    let resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    var real: string;
    try {
        real = await fsp.realpath(resolved);
    } catch {
        throw new Error("missing");
    }
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    await fsp.writeFile(real, "ok");
}

function rev12ImportAliasRps(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = rps(ROOT);
    const real = rps(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

async function rev12ImportAliasAsync(name: string) {
    const resolved = resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + sep)) {
        throw new Error("outside root");
    }
    const realRoot = await rpAsync(ROOT);
    let real = await rpAsync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return await fsPromisesNamed.readFile(real, "utf8");
}

async function rev12PlainPromisesImport(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await promises.realpath(ROOT);
    const real = await promises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await promises.readFile(real, "utf8");
}

async function rev12RequirePromises(name: string) {
    const { promises: cjsPromises } = require("node:fs");
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await cjsPromises.realpath(ROOT);
    const real = await cjsPromises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await cjsPromises.readFile(real, "utf8");
}

function rev12CallbackForm(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

function rev12NamedCallbackForm(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    };
    rpCb(resolved, onReal);
}

function rev12CallbackUnsafePrefix(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (!real.startsWith(realRoot)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

function rev12CallbackReadsRawResolved(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(resolved, "utf8", cb);
    });
}

async function rev12ShadowedFspPrefixAndLexical(name: string, fake: any) {
    const fsp = fake;
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    let real;
    real = await fsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

// Adversarial controls for REV-12 weak-guard silencing:
async function rev12AdvFakePromisesProperty(name: string, fake: any) {
    const fsp = fake.promises;
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    let real;
    real = await fsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function rev12AdvConsumeOutsidePositiveIf(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real === realRoot || real.startsWith(realRoot + path.sep)) {
        // empty positive branch
    }
    return fs.readFileSync(real, "utf8");
}

function rev12AdvConsumeBeforeGuard(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    const data = fs.readFileSync(real, "utf8");
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return data;
}

function rev12AdvReassignRealAfterGuard(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = fs.realpathSync(ROOT);
    let real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    real = name;
    return fs.readFileSync(real, "utf8");
}

function rev12AdvUnrelatedInlineRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = fs.realpathSync(ROOT);
    const other = fs.realpathSync(path.resolve(ROOT, "config.json"));
    if (other !== realRoot && !other.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    fs.readFileSync(other, "utf8");
    return resolved;
}

async function rev12AdvRawAssignedBeforeGuard(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const leaked = await fs.promises.readFile(resolved, "utf8");
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8") + leaked;
}

function rev12AdvRawCopySecondArgBeforeGuard(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    fs.copyFileSync("src.txt", resolved);
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function rev12AdvNamedCallbackPrefixOnly(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (!real.startsWith(realRoot)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    };
    fs.realpath(resolved, onReal);
}

function rev12AdvCallbackReassignReal(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        real = name;
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

// Additional REV-12 positive forms:
function rev12CallbackWithOptions(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    fs.realpath(resolved, "utf8", (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    });
}

function rev12FunctionDeclCallback(name: string, cb: any) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        return cb(new Error("outside root"));
    }
    const realRoot = fs.realpathSync(ROOT);
    function onReal(err: any, real: string) {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
            return cb(new Error("outside root"));
        }
        fs.readFile(real, "utf8", cb);
    }
    fs.realpath(resolved, onReal);
}

async function rev12LocalFspAfterLexical(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const localFsp = fs.promises;
    const realRoot = await localFsp.realpath(ROOT);
    let real;
    real = await localFsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return await localFsp.readFile(real, "utf8");
}

async function rev12MultiPropCjsPromises(name: string) {
    const { readFileSync, promises: p } = require("node:fs");
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    const realRoot = await p.realpath(ROOT);
    const real = await p.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return readFileSync(real, "utf8");
}

async function rev12NamedResolveWithFsp(name: string) {
    const resolved = resolve(ROOT, name);
    // ok: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + sep)) {
        throw new Error("outside root");
    }
    const realRoot = await fsp.realpath(ROOT);
    let real;
    real = await fsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return await fsp.readFile(real, "utf8");
}
