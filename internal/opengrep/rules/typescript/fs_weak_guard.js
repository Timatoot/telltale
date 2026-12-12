const fs = require("node:fs");
const path = require("node:path");

const ROOT = "/workspace";

function lexicalOnly(name) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-lexical-only
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function prefixNoSep(name) {
    const resolved = path.resolve(ROOT, name);
    // ruleid: fs-weak-guard-prefix-collision
    if (!resolved.startsWith(ROOT)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
}

function naiveStrip(name) {
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replace(/\.\./g, "");
}

function safeRealpath(name) {
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    // ok: fs-weak-guard-lexical-only
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
        throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
}

module.exports = { lexicalOnly, prefixNoSep, naiveStrip, safeRealpath };

// JavaScript realpath parity: these fixtures are parsed, never executed.
import { realpathSync as canonical } from "node:fs";
import { realpath as canonicalAsync } from "node:fs/promises";

function jsNamedConfined(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}

function jsNamedPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    // ruleid: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    return fs.readFileSync(real);
}

function jsCommonJSConfined(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}

function jsCommonJSPrefixOnly(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    // ruleid: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    return fs.readFileSync(real);
}

async function jsPromisesConfined(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    // ok: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    return fs.readFileSync(real);
}

async function jsPromisesPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    // ruleid: fs-weak-guard-prefix-collision
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    return fs.readFileSync(real);
}
