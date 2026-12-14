const fs = require("node:fs");

// JavaScript realpath parity: these fixtures are parsed, never executed.
import { realpathSync as canonical } from "node:fs";
import { realpath as canonicalAsync } from "node:fs/promises";

function jsNamedConfined(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    return fs.writeFileSync(real, "data");
}

function jsNamedPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-write-taint
    return fs.writeFileSync(real, "data");
}

function jsCommonJSConfined(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    return fs.writeFileSync(real, "data");
}

function jsCommonJSPrefixOnly(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-write-taint
    return fs.writeFileSync(real, "data");
}

async function jsPromisesConfined(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    return fs.writeFileSync(real, "data");
}

async function jsPromisesPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-write-taint
    return fs.writeFileSync(real, "data");
}

function shadowedCanonical(name, canonical) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    return fs.writeFileSync(real, "data");
}
function checkedDifferentOperand(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    return fs.writeFileSync(name, "data");
}

import { relative, isAbsolute, sep } from "node:path";

function namedStrictThrow(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

function namedStrictReturn(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return;
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

function namedStrictPositive(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel)) {
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
    }
}

// REV-12 JS parity: let/var/split-assign, fsp = fs.promises, plain { promises }, CJS alias, callback.
const jsRoot = "/workspace";
const jsFsp = fs.promises;

async function jsRev12LetFspWrite(name) {
    const path = require("node:path");
    const realRoot = await jsFsp.realpath(jsRoot);
    let real;
    real = await jsFsp.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    await jsFsp.writeFile(real, "data");
}

function jsRev12CjsAliasWrite(name) {
    const path = require("node:path");
    const { realpathSync: rps } = require("node:fs");
    const realRoot = rps(jsRoot);
    const real = rps(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

async function jsRev12RequirePromisesWrite(name) {
    const path = require("node:path");
    const { promises } = require("node:fs");
    const realRoot = await promises.realpath(jsRoot);
    const real = await promises.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    await promises.writeFile(real, "data");
}

function jsRev12CallbackWrite(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    fs.realpath(path.resolve(jsRoot, name), function (err, real) {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

function jsRev12CallbackPrefixOnlyWrite(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    fs.realpath(path.resolve(jsRoot, name), function (err, real) {
        if (err) return cb(err);
        if (!real.startsWith(realRoot)) return cb(new Error());
        // ruleid: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

async function jsRev12AdvFakePromisesPropWrite(name, fake) {
    const path = require("node:path");
    const jsFsp = fake.promises;
    const realRoot = await jsFsp.realpath(jsRoot);
    const real = await jsFsp.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    fs.writeFileSync(real, "data");
}

// REV-51 JS parity: CJS require("file-type") and dot-allowing .replace() with same-segment literal prefix/suffix.
const { fileTypeFromBuffer: jsDetectBuf } = require("file-type");
const jsFt = require("file-type");

async function jsRev51FileTypeWrite(buf, name) {
    const path = require("node:path");
    const ext1 = (await jsDetectBuf(buf))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `audio_${Date.now()}.${ext1}`), buf);

    const detected = await jsFt.fileTypeFromFile(name);
    // ok: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `audio_${detected?.ext || "bin"}`), buf);

    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `${detected?.mime}`), buf);
}

async function jsRev51FileTypeShadowWrite(jsDetectBuf, buf) {
    const path = require("node:path");
    const ext = (await jsDetectBuf(buf))?.ext || "bin";
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `audio_${ext}`), buf);
}

function jsRev51DotReplaceWrite(name, other) {
    const path = require("node:path");
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `media_${clean}`), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, "media_" + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `sub/${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(jsRoot, `${other}_${clean}`), "");
}
