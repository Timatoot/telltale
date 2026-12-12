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

function safeRealpathSync(name: string) {
    const realRoot = fs.realpathSync(ROOT);
    const resolved = path.resolve(ROOT, name);
    const real = fs.realpathSync(resolved);
    // ok: fs-weak-guard-lexical-only
    // ok: fs-weak-guard-prefix-collision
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
    // ok: fs-weak-guard-prefix-collision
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

function safeNonPathStartsWith(url: string, prefix: string) {
    // ok: fs-weak-guard-prefix-collision
    if (url.startsWith(prefix)) {
        return url;
    }
    return "";
}

function safeNonFsJoin(name: string) {
    // ok: fs-weak-guard-uncanonicalized-join
    return path.join("cache-key", name);
}

function safeAllowlistReplace(name: string) {
    // ok: fs-weak-guard-naive-dotdot
    const safe = name.replace(/[^A-Za-z0-9_-]+/g, "");
    // ok: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(path.join(ROOT, safe), "utf8");
}

function safeRealpathSyncNamed(name: string) {
    const realRoot = realpathSync(ROOT);
    const real = realpathSync(resolve(ROOT, name));
    // ok: fs-weak-guard-lexical-only
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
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
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.copyFileSync(path.join(ROOT, name), "fixed");
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.renameSync("fixed", path.join(ROOT, name));
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.statSync(path.join(ROOT, name));
    // ruleid: fs-weak-guard-uncanonicalized-join
    fs.mkdirSync(path.join(ROOT, name));
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replaceAll(/\.\./g, "");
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
    // ruleid: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    return fs.readFileSync(resolved);
}
function checkedRelativeAfterPrefix(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    // ruleid: fs-weak-guard-lexical-only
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

function prefixBeforeInlineRealpath(name: string) {
    const resolved = path.resolve(ROOT, name);
    // ok: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) throw new Error();
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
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
