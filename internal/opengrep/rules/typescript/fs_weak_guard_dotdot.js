const fs = require("node:fs");
const path = require("node:path");

const ROOT = "/workspace";

function naiveStrip(name) {
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replace(/\.\./g, "");
}

function naiveStripAll(name) {
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replaceAll("..", "");
}

function safeAllowlistStrip(name) {
    // ok: fs-weak-guard-naive-dotdot
    return name.replace(/[^A-Za-z0-9._-]+/g, "");
}

function safeRealpath(name) {
    const realRoot = fs.realpathSync(ROOT);
    const realTarget = fs.realpathSync(path.resolve(realRoot, name));
    const rel = path.relative(realRoot, realTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error("outside root");
    }
    // ok: fs-weak-guard-naive-dotdot
    return fs.readFileSync(realTarget, "utf8");
}

module.exports = { naiveStrip, naiveStripAll, safeAllowlistStrip, safeRealpath };
