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
