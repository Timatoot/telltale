const fs = require("fs");
const { readFile: read } = require("node:fs/promises");

exports.openNote = async function (args) {
    // ruleid: fs-read
    await read(args["path"]);
    // ruleid: fs-read
    await fs.promises.open(args.path);
    // ruleid: fs-read
    fs.openSync(args.path, "r+");
    // ruleid: fs-read
    fs.open(args.path, "r", callback);
    // ok: fs-read
    fs.openSync(args.path, "wx");
    // ok: fs-read
    fs.openSync(args.path, "a");
    // ok: fs-read
    read("notes", args.encoding);
};

server.setRequestHandler(CallToolRequestSchema, request => {
    // ruleid: fs-read
    return fs.readdirSync(request.params.arguments.path);
});

const readNote = ({ path, encoding }) => {
    // ruleid: fs-read
    return fs.readFile(path, encoding, callback);
};

function nested(args) {
    // ok: fs-read
    return consume(fs.readFileSync("notes/catalog", args.encoding));
}

function openModes(args) {
    // ruleid: fs-read
    fs.openSync(args.path, fs.constants.O_RDONLY);
    // ruleid: fs-read
    fs.openSync(args.path, 2);
    // ruleid: fs-read
    fs.openSync(args.path, "ax+");
    // ok: fs-read
    fs.openSync(args.path, fs.constants.O_WRONLY);
    // ok: fs-read
    inspect(args.path, "r", fs.openSync(args.path, "w"));
}

function readWithLocalPath(args) {
    const root = "/workspace";
    const path = require("node:path");
    const resolved = path.resolve(root, args.path);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(resolved);
}

let letFS = require("node:fs");
var varFS = require("fs");

function cjsVariants(args, callback) {
    // ruleid: fs-read
    letFS.readFileSync(args.path);
    // ruleid: fs-read
    varFS.readFileSync(args.path);
    // ruleid: fs-read
    letFS.open(args.path, callback);
    // ok: fs-read
    letFS.openSync(args.path, callback);
}

function safeFilename(name) {
    // ok: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""));
    // ruleid: fs-read
    fs.readFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[-]+|[-]+$/g, ""));
}

function lookupFilename(key) {
    const row = db.all("SELECT path FROM records WHERE id = ?", [key])[0];
    // ok: fs-read
    fs.readFileSync(row.path);
    // ruleid: fs-read
    fs.readFileSync(key);
}

// JavaScript realpath parity: these fixtures are parsed, never executed.
import { realpathSync as canonical } from "node:fs";
import { realpath as canonicalAsync } from "node:fs/promises";

function jsNamedConfined(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real);
}

function jsNamedPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real);
}

function jsCommonJSConfined(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real);
}

function jsCommonJSPrefixOnly(name) {
    const path = require("node:path");
    const { realpathSync } = require("fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real);
}

async function jsPromisesConfined(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real);
}

async function jsPromisesPrefixOnly(name) {
    const path = require("node:path");
    const realRoot = await canonicalAsync("/workspace");
    const real = await canonicalAsync(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real);
}

function shadowedCanonical(name, canonical) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real);
}
function checkedDifferentOperand(name) {
    const path = require("node:path");
    const realRoot = canonical("/workspace");
    const real = canonical(path.resolve("/workspace", name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(name);
}

import { relative, isAbsolute, sep } from "node:path";

function namedStrictThrow(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real);
}

function namedStrictReturn(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return;
    // ok: fs-read
    return fs.readFileSync(real);
}

function namedStrictPositive(name) {
    const { realpathSync } = require("node:fs");
    const realRoot = realpathSync("/workspace");
    const real = realpathSync(name);
    const rel = relative(realRoot, real);
    if (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel)) {
    // ok: fs-read
    return fs.readFileSync(real);
    }
}

// REV-12 JS parity: let/var/split-assign, fsp = fs.promises, plain { promises }, CJS alias, inline, callback.
const jsRoot = "/workspace";
const jsFsp = fs.promises;

async function jsRev12LetFspRead(name) {
    const path = require("node:path");
    const realRoot = await jsFsp.realpath(jsRoot);
    const resolved = path.resolve(jsRoot, name);
    let real;
    real = await jsFsp.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await jsFsp.readFile(real, "utf8");
}

function jsRev12CjsAliasRead(name) {
    const path = require("node:path");
    const { realpathSync: rps } = require("node:fs");
    const realRoot = rps(jsRoot);
    const resolved = path.resolve(jsRoot, name);
    const real = rps(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return fs.readFileSync(real, "utf8");
}

async function jsRev12RequirePromisesRead(name) {
    const path = require("node:path");
    const { promises } = require("node:fs");
    const realRoot = await promises.realpath(jsRoot);
    const resolved = path.resolve(jsRoot, name);
    const real = await promises.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return await promises.readFile(real, "utf8");
}

function jsRev12CallbackRead(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    const resolved = path.resolve(jsRoot, name);
    fs.realpath(resolved, function (err, real) {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function jsRev12CallbackPrefixOnlyRead(name, cb) {
    const path = require("node:path");
    const realRoot = fs.realpathSync(jsRoot);
    const resolved = path.resolve(jsRoot, name);
    fs.realpath(resolved, function (err, real) {
        if (err) return cb(err);
        if (!real.startsWith(realRoot)) return cb(new Error());
        // ruleid: fs-read
        fs.readFile(real, "utf8", cb);
    });
}

function jsRev12MultiPropCjsAliasRead(name) {
    const path = require("node:path");
    const { readFileSync, realpathSync: rps } = require("node:fs");
    const realRoot = rps(jsRoot);
    const real = rps(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-read
    return readFileSync(real, "utf8");
}

async function jsRev12AdvFakePromisesPropRead(name, fake) {
    const path = require("node:path");
    const jsFsp = fake.promises;
    const realRoot = await jsFsp.realpath(jsRoot);
    const real = await jsFsp.realpath(path.resolve(jsRoot, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-read
    return fs.readFileSync(real, "utf8");
}

// REV-51 JS parity: CJS require("file-type") and dot-allowing .replace() with same-segment literal prefix/suffix.
const { fileTypeFromBuffer: jsDetectBuf } = require("file-type");

async function jsRev51FileTypeRead(buf) {
    const path = require("node:path");
    const detected = await jsDetectBuf(buf);
    // ok: fs-read
    fs.readFileSync(path.join(jsRoot, `audio_${detected?.ext || "bin"}`));
    // ruleid: fs-read
    fs.readFileSync(path.join(jsRoot, `${detected?.mime}`));
}

function jsRev51DotReplaceRead(name) {
    const path = require("node:path");
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-read
    fs.readFileSync(path.join(jsRoot, `media_${clean}`));
    // ruleid: fs-read
    fs.readFileSync(path.join(jsRoot, clean));
}
