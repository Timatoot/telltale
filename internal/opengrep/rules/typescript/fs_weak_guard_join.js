const fs = require("node:fs");
const path = require("node:path");

const ROOT = "/workspace";

function uncanonicalizedJoinGuard(name) {
    const joined = path.join(ROOT, name);
    // ruleid: fs-weak-guard-uncanonicalized-join
    if (!joined.startsWith(ROOT + path.sep)) {
        throw new Error("outside root");
    }
    return joined;
}

function uncanonicalizedJoinDirect(name) {
    // ruleid: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(path.join(ROOT, name), "utf8");
}

function safeNonFsJoin(name) {
    // ok: fs-weak-guard-uncanonicalized-join
    return path.join("cache-key", name);
}

function safeAllowlistReplace(name) {
    const safe = name.replace(/[^A-Za-z0-9_-]+/g, "");
    // ok: fs-weak-guard-uncanonicalized-join
    return fs.readFileSync(path.join(ROOT, safe), "utf8");
}

module.exports = { uncanonicalizedJoinGuard, uncanonicalizedJoinDirect, safeNonFsJoin, safeAllowlistReplace };
