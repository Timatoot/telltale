const fs = require("node:fs");
const path = require("node:path");

const ROOT = "/workspace";

function naiveStrip(name) {
    // ruleid: fs-weak-guard-naive-dotdot
    return name.replace(/\.\./g, "");
}

module.exports = { lexicalOnly, prefixNoSep, naiveStrip, safeRealpath };

// JavaScript realpath parity: these fixtures are parsed, never executed.
import { realpathSync as canonical } from "node:fs";
import { realpath as canonicalAsync } from "node:fs/promises";

// REV-12 JS parity: let/var/split-assign, fsp = fs.promises, plain { promises }, CJS alias, inline, callback.
const fsp = fs.promises;
