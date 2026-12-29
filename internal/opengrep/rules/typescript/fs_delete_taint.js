const fs = require("node:fs");

// JavaScript realpath parity: these fixtures are parsed, never executed.
import { realpathSync as canonical } from "node:fs";
import { realpath as canonicalAsync } from "node:fs/promises";

function jsNamedConfined(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    return fs.unlinkSync(real);
}

function jsNamedPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-delete-taint
    return fs.unlinkSync(real);
}

function jsCommonJSConfined(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    return fs.unlinkSync(real);
}

function jsCommonJSPrefixOnly(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-delete-taint
    return fs.unlinkSync(real);
}

async function jsPromisesConfined(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    return fs.unlinkSync(real);
}

async function jsPromisesPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-delete-taint
    return fs.unlinkSync(real);
}

function shadowedCanonical(name, canonical) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    return fs.unlinkSync(real);
}
function checkedDifferentOperand(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    return fs.unlinkSync(name);
}

import { relative, isAbsolute, sep } from "node:path";

function namedStrictThrow(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) throw new Error();
    // ok: fs-delete-taint
    fs.unlinkSync(real);
}

function namedStrictReturn(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return;
    // ok: fs-delete-taint
    fs.unlinkSync(real);
}

function namedStrictPositive(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel)) {
    // ok: fs-delete-taint
    fs.unlinkSync(real);
    }
}

// REV-12 JS parity: let/var/split-assign, fsp = fs.promises, plain { promises }, CJS alias, callback.
const jsRoot = "/workspace";
const jsFsp = fs.promises;

async function jsRev12LetFspDelete(name) {
    const path = require("node:path");
    const realRoot = await jsFsp.realpath(jsRoot);
    let real;
    real = await jsFsp.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await jsFsp.unlink(real);
}

function jsRev12CjsAliasDelete(name) {
    const path = require("node:path");
    const { realpathSync: rps } = require("node:fs");
    const realRoot = rps(jsRoot);
    const real = rps(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    fs.unlinkSync(real);
}

async function jsRev12RequirePromisesDelete(name) {
    const path = require("node:path");
    const { promises } = require("node:fs");
    const realRoot = await promises.realpath(jsRoot);
    const real = await promises.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await promises.unlink(real);
}

function jsRev12CallbackDelete(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    fs.realpath(path.resolve(jsRoot, name), function (err, real) {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-delete-taint
        fs.unlink(real, cb);
    });
}

function jsRev12CallbackPrefixOnlyDelete(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    fs.realpath(path.resolve(jsRoot, name), function (err, real) {
        if (err) return cb(err);
        if (!real.startsWith(realRoot)) return cb(new Error());
        // ruleid: fs-delete-taint
        fs.unlink(real, cb);
    });
}

async function jsRev12AdvFakePromisesPropDelete(name, fake) {
    const path = require("node:path");
    const jsFsp = fake.promises;
    const realRoot = await jsFsp.realpath(jsRoot);
    const real = await jsFsp.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    fs.unlinkSync(real);
}

// REV-51 JS parity: CJS require("file-type") and dot-allowing .replace() with same-segment literal prefix/suffix.
const { fileTypeFromBuffer: jsDetectBuf } = require("file-type");
const jsFt = require("file-type");

async function jsRev51FileTypeDelete(buf, name) {
    const path = require("node:path");
    const ext1 = (await jsDetectBuf(buf))?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `audio_${Date.now()}.${ext1}`));

    const detected = await jsFt.fileTypeFromFile(name);
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `audio_${detected?.ext || "bin"}`));

    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `${detected?.mime}`));
}

async function jsRev51FileTypeShadowDelete(jsFt, buf) {
    const path = require("node:path");
    const ext = (await jsFt.fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `audio_${ext}`));
}

function jsRev51DotReplaceDelete(name, other) {
    const path = require("node:path");
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `media_${clean}`));
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, clean + ".tmp"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, clean));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `sub/${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(jsRoot, `${other}_${clean}`));
}

// REV-15 JS parity: server temp-dir cleanup guard and attacker-controlled dirname.
function jsRev15SafeTempFallbackCleanup(requestedFilePath) {
    const path = require("node:path");
    const os = require("node:os");
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "payload.bin");
    }
    if (requestedFilePath === undefined) {
        // ok: fs-delete-taint
        fs.rmSync(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

function jsRev15UnsafeAttackerDirname(userPath) {
    const path = require("node:path");
    // ruleid: fs-delete-taint
    fs.rmSync(path.dirname(userPath), { recursive: true, force: true });
}

function jsRev15UnsafeGuardedOtherPath(requestedFilePath, userPath) {
    const path = require("node:path");
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        fs.rmSync(path.dirname(userPath), { recursive: true, force: true });
    }
}
