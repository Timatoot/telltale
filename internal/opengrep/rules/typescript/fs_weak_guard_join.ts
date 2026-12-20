import * as fs from "node:fs";
import * as path from "node:path";
import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";
import { resolve, relative, isAbsolute, sep, join } from "node:path";

const ROOT = "/workspace";

function uncanonicalizedJoinGuard(name: string) {
    const joined = path.join(ROOT, name);
    // ruleid: fs-weak-guard-uncanonicalized-join
    if (!joined.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    return joined;
}

function uncanonicalizedJoinIncludes(name: string) {
    const joined = join(ROOT, name);
    // ruleid: fs-weak-guard-uncanonicalized-join
    if (joined.includes("..")) {
        throw new Error("outside root");
    }
    return joined;
}

function uncanonicalizedJoinDirect(name: string) {
    // ruleid: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(path.join(ROOT, name), "utf8");
}

function safeNonFsJoin(name: string) {
    // ok: fs-weak-guard-uncanonicalized-join
    return path.join("cache-key", name);
}

function safeAllowlistReplace(name: string) {
    const safe = name.replace(/[^A-Za-z0-9_-]+/g, "");
    // ok: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(path.join(ROOT, safe), "utf8");
}

function rootOnlyRealpathUncanonJoin(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const joined = path.join(realRoot, name);
    // ruleid: fs-weak-guard-uncanonicalized-join
    if (!joined.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return joined;
}

function additionalFileOperations(name: string) {
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.copyFileSync(path.join(ROOT, name), "fixed");
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.renameSync("fixed", path.join(ROOT, name));
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.statSync(path.join(ROOT, name));
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.mkdirSync(path.join(ROOT, name));
    return name.replaceAll(/\.\./g, "");
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";
import { promises as fsPromisesNamed } from "node:fs";
import { promises } from "node:fs";

const fsp = fs.promises;

// Adversarial controls for REV-12 weak-guard silencing:

function rev12AdvUncheckedCallbackOnJoin(name: string, cb: any) {
    const joined = path.join(ROOT, name);
    fs.realpath(joined, (err, real) => {
        if (err) return cb(err);
        fs.readFile(real, "utf8", cb);
    });
    // ruleid: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(joined, "utf8");
}

// Additional REV-12 positive forms:
