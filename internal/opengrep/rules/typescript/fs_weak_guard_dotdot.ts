import * as fs from "node:fs";
import * as path from "node:path";
import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";
import { resolve, relative, isAbsolute, sep, join } from "node:path";

const ROOT = "/workspace";

function naiveDotDotReplace(name: string) {
    // ruleid: fs-weak-guard-naive-dotdot
    const cleaned = name.replace("..", "");
    return cleaned;
}

function naiveDotDotRegex(name: string) {
    // ruleid: fs-weak-guard-naive-dotdot
    const cleaned = name.replace(/\.\./g, "");
    return cleaned;
}

function safeAllowlistReplace(name: string) {
    // ok: fs-weak-guard-naive-dotdot
    const safe = name.replace(/[^A-Za-z0-9_-]+/g, "");
    return fs.readFileSync(path.join(ROOT, safe), "utf8");
}

function rootOnlyRealpathNaiveDotDot(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    // ruleid: fs-weak-guard-naive-dotdot
    const cleaned = name.replace("..", "");
    return path.join(realRoot, cleaned);
}

function safeDotDotFollowedByRealpath(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    // ok: fs-weak-guard-naive-dotdot
    const cleaned = name.replace("..", "");
    const real = fs.realpathSync(path.resolve(realRoot, cleaned));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

function additionalFileOperations(name: string) {
    fs.copyFileSync(path.join(ROOT, name), "fixed");
    fs.renameSync("fixed", path.join(ROOT, name));
    fs.statSync(path.join(ROOT, name));
    fs.mkdirSync(path.join(ROOT, name));
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replaceAll(/\.\./g, "");
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";
import { promises as fsPromisesNamed } from "node:fs";
import { promises } from "node:fs";

const fsp = fs.promises;

async function rev12JoinAndDotDotWithLetAndAlias(name: string) {
    const realRoot = rps(ROOT);
    // ok: fs-weak-guard-naive-dotdot
    let cleaned = name.replace("..", "");
    let joined = path.join(realRoot, cleaned);
    let real;
    real = rps(joined);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

// Adversarial controls for REV-12 weak-guard silencing:

// Additional REV-12 positive forms:
