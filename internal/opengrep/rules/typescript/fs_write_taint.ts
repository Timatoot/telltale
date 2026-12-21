import fs from "fs";
import crypto from "node:crypto";
import { promises } from "fs";
import { promises as files } from "node:fs";
import { copyFile as copy } from "node:fs/promises";
import extra from "fs-extra";
import * as path from "node:path";
import { resolve, relative, isAbsolute, sep } from "node:path";

const root = "/workspace";
function change(name: string) {
    // ruleid: fs-write-taint
    fs.promises.writeFile(name, "");
    // ruleid: fs-write-taint
    fs.appendFileSync(name, "");
    // ruleid: fs-write-taint
    fs.createWriteStream(name);
    // ruleid: fs-write-taint
    copy("source", name);
    // ok: fs-write-taint
    copy(name, "destination");
    // ruleid: fs-write-taint
    files.rename("source", name);
    // ruleid: fs-write-taint
    files.rename(name, "destination");
    // ruleid: fs-write-taint
    extra.outputFileSync(name, "");
    // ruleid: fs-write-taint
    extra.writeJson(name, {});
    // ok: fs-write-taint
    fs.writeFileSync("destination", name);
    // ok: fs-write-taint
    other.writeFile(name, "");
}

function confined(name: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(resolved, "");
}
function prefix(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved.startsWith(root)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function untrustedRoot(name: string, base: string) {
    const resolved = path.resolve(base, name);
    if (resolved === base || resolved.startsWith(base + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function relativeBranch(name: string) {
    const resolved = path.resolve(root, name);
    const rel = path.relative(root, resolved);
    if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
        // ok: fs-write-taint
        fs.promises.writeFile(resolved, "");
    }
}

function append(name: string) {
    // ruleid: fs-write-taint
    return promises.appendFile(name, "");
}

function promisesAlias(name: string) {
    const fsp = fs.promises;
    // ruleid: fs-write-taint
    fsp.writeFile(name, "");
    const { writeFile } = fs.promises;
    // ruleid: fs-write-taint
    writeFile(name, "");
}

function namedPathConfined(name: string) {
    const resolved = resolve(root, name);
    const rel = relative(root, resolved);
    if (rel.startsWith("..") || isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(resolved, "");
}

function typedDestructShadow({ path }: { path: any }, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function uninitShadow(name: string) {
    let path;
    path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-write-taint
        fs.writeFileSync(resolved, "");
    }
}

function braceFreeWrite(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ok: fs-write-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) fs.writeFileSync(resolved, "");
    // ruleid: fs-write-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) fs.writeFileSync(other, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(resolved, "");
}

function namedBraceFreeWrite(name: string, other: string) {
    const resolved = resolve(root, name);
    // ok: fs-write-taint
    if (resolved === root || resolved.startsWith(root + sep)) fs.writeFileSync(resolved, "");
    // ruleid: fs-write-taint
    if (resolved === root || resolved.startsWith(root + sep)) fs.writeFileSync(other, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(resolved, "");
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: fs-write-taint
    fs.writeFileSync(row.value, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(key, "");
}


function strictFilenames(name: string) {
    // ok: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""), "");
    // ok: fs-write-taint
    fs.writeFileSync(name.replace(/[^\w-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9.-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9\/-]+/g, "-"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/g, "/"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(name.replace(/[^A-Za-z0-9-]+/g, "$&"), "");
}

import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";

function realpathWriteConfined(name: string) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

async function realpathWritePromisesConfined(name: string) {
    const realRoot = await fs.promises.realpath(root);
    const real = await fs.promises.realpath(path.resolve(root, name));
    const rel = path.relative(realRoot, real);
    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error();
    // ok: fs-write-taint
    await fs.promises.writeFile(real, "data");
}

async function realpathWriteNamedConfined(name: string) {
    const realRoot = await realpath(root);
    const real = await realpath(resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + sep)) {
        // ok: fs-write-taint
        await files.writeFile(real, "data");
    }
}

function realpathWriteNoSep(name: string) {
    const realRoot = realpathSync(root);
    const real = realpathSync(path.resolve(root, name));
    if (!real.startsWith(realRoot)) throw new Error();
    // ruleid: fs-write-taint
    fs.writeFileSync(real, "data");
}

const moduleRealRoot = "/workspace";

async function realpathWriteAsyncShadowRoot(moduleRealRoot: string, name: string) {
    const real = await fs.promises.realpath(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    await fs.promises.writeFile(real, "data");
}

function realpathWriteLocalShadowRoot(base: string, name: string) {
    const moduleRealRoot = fs.realpathSync(base);
    const real = fs.realpathSync(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    fs.writeFileSync(real, "data");
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";
const fspWrite = fs.promises;

async function rev12LetSplitAssignFspWrite(name: string) {
    const realRoot = await fspWrite.realpath(root);
    const resolved = path.resolve(root, name);
    let real: string;
    real = await fspWrite.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    await fspWrite.writeFile(real, "data");
}

function rev12ImportAliasRpsWrite(name: string) {
    const realRoot = rps(root);
    const real = rps(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    fs.writeFileSync(real, "data");
}

async function rev12ImportAliasAsyncWrite(name: string) {
    const realRoot = await rpAsync(root);
    let real = await rpAsync(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    await fspWrite.writeFile(real, "data");
}

async function rev12PlainPromisesWrite(name: string) {
    const realRoot = await promises.realpath(root);
    const real = await promises.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-write-taint
    await promises.writeFile(real, "data");
}

function rev12CallbackWrite(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

function rev12NamedCallbackWrite(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-write-taint
        fs.writeFile(real, "data", cb);
    };
    rpCb(resolved, onReal);
}

function rev12CallbackUncheckedWrite(name: string, cb: any) {
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        // ruleid: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

function rev12CallbackWrongVarWrite(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-write-taint
        fs.writeFile(resolved, "data", cb);
    });
}

function rev12CallbackReassignedWrite(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), (err, real) => {
        if (err) return cb(err);
        real = name;
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

async function rev12AdvFakePromisesPropWrite(name: string, fake: any) {
    const fspWrite = fake.promises;
    const realRoot = await fspWrite.realpath(root);
    const real = await fspWrite.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    await fs.promises.writeFile(real, "data");
}

async function rev12AdvLocalShadowBaseRootFspWrite(base: string, name: string) {
    const root = base;
    const realRoot = await fspWrite.realpath(root);
    const real = await fspWrite.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-write-taint
    await fspWrite.writeFile(real, "data");
}

function rev12AdvCallbackUntrustedRootWrite(root: string, name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

function rev12AdvNamedCallbackUnrelatedArrowWrite(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-write-taint
        fs.writeFile(real, "data", cb);
    };
    fs.realpath(path.resolve(root, name), onReal);
    otherApi(name, (err: any, real: string) => {
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-write-taint
        fs.writeFile(real, "data", cb);
    });
}

// REV-51: file-type .ext sanitizers and dot-allowing .replace() with same-segment literal prefix/suffix.
import { fileTypeFromBuffer, fileTypeFromFile, fileTypeFromBuffer as detectBuf } from "file-type";
import * as ftNs from "file-type";
import ftDefault from "file-type";

async function rev51FileTypeWriteSafe(buf: Buffer, name: string, cb: () => void) {
    cb();
    const ext1 = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `whatsapp_audio_${Date.now()}.${ext1}`), buf);

    const detected = await fileTypeFromBuffer(buf);
    const ext2 = detected?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `whatsapp_audio_${Date.now()}.${ext2}`), buf);

    let extBranch = "bin";
    if (detected?.ext) {
        extBranch = detected.ext;
    }
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${Date.now()}.${extBranch}`), buf);

    let detectedSplit;
    detectedSplit = await fileTypeFromFile(name);
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${detectedSplit?.ext ?? "bin"}`), buf);

    const extAlias = (await detectBuf(buf))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${extAlias}`), buf);

    const extNs = (await ftNs.fileTypeFromBuffer(buf))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${extNs}`), buf);

    const extDefault = (await ftDefault.fileTypeFromFile(name))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${extDefault}`), buf);

    const { fileTypeFromBuffer: dynDetect } = await import("file-type");
    const extDyn = (await dynDetect(buf))?.ext || "bin";
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${extDyn}`), buf);
}

async function rev51FileTypeWriteUnsafe(buf: Buffer, name: string, cond: boolean) {
    const detected = await fileTypeFromBuffer(buf);
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${detected?.mime}`), buf);
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${detected?.ext || name}`), buf);

    let reassigned = await fileTypeFromBuffer(buf);
    reassigned = { ext: name } as any;
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${reassigned?.ext}`), buf);

    let condReassigned = await fileTypeFromBuffer(buf);
    if (cond) {
        condReassigned = { ext: name } as any;
    }
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${condReassigned?.ext}`), buf);

    const mutated: any = await fileTypeFromBuffer(buf);
    mutated.ext = name;
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${mutated.ext}`), buf);
}

async function rev51FileTypeShadowParamWrite(fileTypeFromBuffer: any, buf: Buffer) {
    const ext = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${ext}`), buf);
}

async function rev51FileTypeShadowLocalWrite(buf: Buffer, fake: any) {
    const { fileTypeFromBuffer } = fake;
    const ext = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${ext}`), buf);
}

async function rev51FileTypeShadowDefaultWrite(ftDefault: any, buf: Buffer) {
    const ext = (await ftDefault.fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `audio_${ext}`), buf);
}

function rev51DotReplaceWriteSafe(name: string) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${clean}`), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `${clean}_${Date.now()}`), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `${Date.now()}_${clean}`), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `${clean}.jpg`), "");
    // ok: fs-write-taint
    fs.writeFileSync(`${root}/media_${clean}`, "");
    // ok: fs-write-taint
    fs.writeFileSync(`${root}/${Date.now()}_${clean}`, "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${name.replace(/[^a-zA-Z0-9._-]/g, "_")}`), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, "media_" + clean), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, Date.now() + "_" + clean), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, clean + ".jpg"), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, "media_" + name.replace(/[^a-zA-Z0-9._-]/g, "_")), "");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, name.replace(/[^a-zA-Z0-9._-]/g, "_") + ".jpg"), "");

    let splitClean: string;
    splitClean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${splitClean}`), "");
}

function rev51DotReplaceWriteUnsafe(name: string, other: string, cond: boolean) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `.${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${clean}.`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `sub/${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${clean}/file`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${other}/${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `${other}_${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${clean}/${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(`${clean}/media_${clean}`, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(`${other}/media_${clean}`, "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media${path.sep}${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `\x2f${clean}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, "sub/" + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, "\x2f" + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, "media\\" + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, clean + "\\file"), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, "." + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, clean + "."), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, other + "_" + clean), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${name.replace(/[^a-zA-Z0-9.-_]/g, "_")}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${name.replace(/[^a-zA-Z0-9._\/-]/g, "_")}`), "");
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${name.replace(/[^a-zA-Z0-9._-]/, "_")}`), "");

    let reassigned = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    if (cond) {
        reassigned = other;
    }
    // ruleid: fs-write-taint
    fs.writeFileSync(path.join(root, `media_${reassigned}`), "");

    if (other) {
        const clean = other;
        // ruleid: fs-write-taint
        fs.writeFileSync(path.join(root, `media_${clean}`), "");
    }
}

function digestWrite(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("hex");
    // ok: fs-write-taint
    fs.writeFileSync(digest, "");
}

function digestSingleQuoteWrite(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest('hex');
    // ok: fs-write-taint
    fs.writeFileSync(digest, "");
}

function rawDigestWrite(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("base64");
    // ruleid: fs-write-taint
    fs.writeFileSync(digest, "");
}
