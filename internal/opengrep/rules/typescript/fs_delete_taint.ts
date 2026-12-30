import * as disk from "node:fs/promises";
import fs from "node:fs";
import crypto from "node:crypto";
import { rmSync } from "fs";
import extra from "fs-extra";
import path from "path";
import { resolve, sep } from "node:path";

const root = "/workspace";
const clean = ({ name }) => {
    // ruleid: fs-delete-taint
    disk.unlink(name);
    // ruleid: fs-delete-taint
    rmSync(name);
    // ruleid: fs-delete-taint
    disk.rmdir(name);
    // ruleid: fs-delete-taint
    extra.removeSync(name);
    // ruleid: fs-delete-taint
    extra.emptyDir(name);
    // ok: fs-delete-taint
    disk.rm("notes", { recursive: name });
    // ok: fs-delete-taint
    other.remove(name);
};
function confined(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ok: fs-delete-taint
        disk.rm(resolved);
        // ruleid: fs-delete-taint
        disk.rm(name);
    }
    // ruleid: fs-delete-taint
    disk.rm(resolved);
}
function prefix(name: string) {
    const resolved = path.resolve(root, name);
    if (resolved.startsWith(root)) {
        // ruleid: fs-delete-taint
        disk.rm(resolved);
    }
}

function shadowedPath(path: any, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function shadowedLocal(name: string) {
    const path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function typedDestructShadow({ path }: { path: any }, name: string) {
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function uninitShadow(name: string) {
    let path;
    path = customPath;
    const resolved = path.resolve(root, name);
    if (resolved === root || resolved.startsWith(root + path.sep)) {
        // ruleid: fs-delete-taint
        disk.unlink(resolved);
    }
}

function namedPathConfined(name: string) {
    const resolved = resolve(root, name);
    if (resolved === root || resolved.startsWith(root + sep)) {
        // ok: fs-delete-taint
        disk.unlink(resolved);
    }
}

function promisesAlias(name: string) {
    const fsp = fs.promises;
    // ruleid: fs-delete-taint
    fsp.unlink(name);
}

function braceFree(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ok: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) disk.unlink(resolved);
    // ruleid: fs-delete-taint
    disk.unlink(resolved);
}
function braceFreeWrongOperand(name: string, other: string) {
    const resolved = path.resolve(root, name);
    // ruleid: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + path.sep)) disk.unlink(other);
}
function namedBraceFree(name: string, other: string) {
    const resolved = resolve(root, name);
    // ok: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + sep)) disk.unlink(resolved);
    // ruleid: fs-delete-taint
    if (resolved === root || resolved.startsWith(root + sep)) disk.unlink(other);
    // ruleid: fs-delete-taint
    disk.unlink(resolved);
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: fs-delete-taint
    fs.unlinkSync(row.value);
    // ruleid: fs-delete-taint
    fs.unlinkSync(key);
}


function strictFilenames(name: string) {
    // ok: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, ""));
    // ok: fs-delete-taint
    fs.unlinkSync(name.replace(/[^\w-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9.-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9\/-]+/g, "-"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/g, "/"));
    // ruleid: fs-delete-taint
    fs.unlinkSync(name.replace(/[^A-Za-z0-9-]+/g, "$&"));
}

import { realpathSync } from "node:fs";
import { realpath } from "node:fs/promises";

function realpathDeleteConfined(name: string) {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + path.sep)) {
        // ok: fs-delete-taint
        fs.unlinkSync(real);
    }
}

async function realpathDeletePromisesConfined(name: string) {
    const realRoot = await fs.promises.realpath(root);
    const real = await fs.promises.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await disk.unlink(real);
}

async function realpathDeleteNamedConfined(name: string) {
    const realRoot = await realpath(root);
    const real = await realpath(resolve(root, name));
    if (real === realRoot || real.startsWith(realRoot + sep)) {
        // ok: fs-delete-taint
        await disk.rm(real);
    }
}

function realpathDeleteNoSep(name: string) {
    const realRoot = realpathSync(root);
    const real = realpathSync(path.resolve(root, name));
    if (real.startsWith(realRoot)) {
        // ruleid: fs-delete-taint
        fs.unlinkSync(real);
    }
}

const moduleRealRoot = "/workspace";

async function realpathDeleteAsyncShadowRoot(moduleRealRoot: string, name: string) {
    const real = await fs.promises.realpath(path.resolve(moduleRealRoot, name));
    if (real !== moduleRealRoot && !real.startsWith(moduleRealRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    await disk.unlink(real);
}

function realpathDeleteLocalShadowRoot(base: string, name: string) {
    const moduleRealRoot = fs.realpathSync(base);
    const real = fs.realpathSync(path.resolve(moduleRealRoot, name));
    if (real === moduleRealRoot || real.startsWith(moduleRealRoot + path.sep)) {
        // ruleid: fs-delete-taint
        fs.unlinkSync(real);
    }
}

// REV-12: let/var/split-assign, fsp = fs.promises, plain { promises }, import/CJS aliases, inline args, callbacks.
import { realpathSync as rps, realpath as rpCb, promises } from "node:fs";
import { realpath as rpAsync } from "node:fs/promises";
const fspDel = fs.promises;

async function rev12LetSplitAssignFspDelete(name: string) {
    const realRoot = await fspDel.realpath(root);
    const resolved = path.resolve(root, name);
    let real: string;
    real = await fspDel.realpath(resolved);
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await fspDel.unlink(real);
}

function rev12ImportAliasRpsDelete(name: string) {
    const realRoot = rps(root);
    const real = rps(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    fs.unlinkSync(real);
}

async function rev12ImportAliasAsyncDelete(name: string) {
    const realRoot = await rpAsync(root);
    let real = await rpAsync(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await disk.unlink(real);
}

async function rev12PlainPromisesDelete(name: string) {
    const realRoot = await promises.realpath(root);
    const real = await promises.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ok: fs-delete-taint
    await promises.unlink(real);
}

function rev12CallbackDelete(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-delete-taint
        fs.unlink(real, cb);
    });
}

function rev12NamedCallbackDelete(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-delete-taint
        fs.unlink(real, cb);
    };
    rpCb(resolved, onReal);
}

function rev12CallbackUncheckedDelete(name: string, cb: any) {
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        // ruleid: fs-delete-taint
        fs.unlink(real, cb);
    });
}

function rev12CallbackWrongVarDelete(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const resolved = path.resolve(root, name);
    fs.realpath(resolved, (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-delete-taint
        fs.unlink(resolved, cb);
    });
}

function rev12CallbackReassignedDelete(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), (err, real) => {
        if (err) return cb(err);
        real = name;
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-delete-taint
        fs.unlink(real, cb);
    });
}

async function rev12AdvFakePromisesPropDelete(name: string, fake: any) {
    const fspDel = fake.promises;
    const realRoot = await fspDel.realpath(root);
    const real = await fspDel.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    await disk.unlink(real);
}

async function rev12AdvLocalShadowBaseRootFspDelete(base: string, name: string) {
    const root = base;
    const realRoot = await fspDel.realpath(root);
    const real = await fspDel.realpath(path.resolve(root, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) throw new Error();
    // ruleid: fs-delete-taint
    await fspDel.unlink(real);
}

function rev12AdvCallbackUntrustedRootDelete(root: string, name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    fs.realpath(path.resolve(root, name), (err, real) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-delete-taint
        fs.unlink(real, cb);
    });
}

function rev12AdvNamedCallbackUnrelatedArrowDelete(name: string, cb: any) {
    const realRoot = fs.realpathSync(root);
    const onReal = (err: any, real: string) => {
        if (err) return cb(err);
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ok: fs-delete-taint
        fs.unlink(real, cb);
    };
    fs.realpath(path.resolve(root, name), onReal);
    otherApi(name, (err: any, real: string) => {
        if (real !== realRoot && !real.startsWith(realRoot + path.sep)) return cb(new Error());
        // ruleid: fs-delete-taint
        fs.unlink(real, cb);
    });
}

// REV-51: file-type .ext sanitizers and dot-allowing .replace() with same-segment literal prefix/suffix.
import { fileTypeFromBuffer, fileTypeFromFile, fileTypeFromBuffer as detectBuf } from "file-type";
import * as ftNs from "file-type";
import ftDefault from "file-type";

async function rev51FileTypeDeleteSafe(buf: Buffer, name: string) {
    const ext1 = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `whatsapp_audio_${Date.now()}.${ext1}`));

    const detected = await fileTypeFromBuffer(buf);
    const ext2 = detected?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `whatsapp_audio_${Date.now()}.${ext2}`));

    let detectedSplit;
    detectedSplit = await fileTypeFromFile(name);
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${detectedSplit?.ext ?? "bin"}`));

    const extAlias = (await detectBuf(buf))?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${extAlias}`));

    const extNs = (await ftNs.fileTypeFromBuffer(buf))?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${extNs}`));

    const extDefault = (await ftDefault.fileTypeFromFile(name))?.ext || "bin";
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${extDefault}`));
}

async function rev51FileTypeDeleteUnsafe(buf: Buffer, name: string, cond: boolean) {
    const detected = await fileTypeFromBuffer(buf);
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `${detected?.mime}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `${detected?.ext || name}`));

    let reassigned = await fileTypeFromBuffer(buf);
    if (cond) {
        reassigned = { ext: name } as any;
    }
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${reassigned?.ext}`));

    const mutated: any = await fileTypeFromBuffer(buf);
    mutated.ext = name;
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${mutated.ext}`));
}

async function rev51FileTypeShadowDelete(fileTypeFromBuffer: any, buf: Buffer) {
    const ext = (await fileTypeFromBuffer(buf))?.ext || "bin";
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `audio_${ext}`));
}

function rev51DotReplaceDeleteSafe(name: string) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `media_${clean}`));
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `${clean}_${Date.now()}`));
    // ok: fs-delete-taint
    fs.unlinkSync(`${root}/media_${clean}`);
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, `media_${name.replace(/[^a-zA-Z0-9._-]/g, "_")}`));
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, "media_" + clean));
    // ok: fs-delete-taint
    fs.unlinkSync(path.join(root, clean + ".jpg"));
}

function rev51DotReplaceDeleteUnsafe(name: string, other: string, cond: boolean) {
    const clean = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, clean));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `.${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `sub/${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `${clean}/file`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `media_${other}/${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `${other}_${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `media_${clean}/${clean}`));
    // ruleid: fs-delete-taint
    fs.unlinkSync(`${clean}/media_${clean}`);
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, "sub/" + clean));
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, other + "_" + clean));

    let reassigned = name.replace(/[^a-zA-Z0-9._-]/g, "_");
    if (cond) {
        reassigned = other;
    }
    // ruleid: fs-delete-taint
    fs.unlinkSync(path.join(root, `media_${reassigned}`));
}

function digestDelete(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("hex");
    // ok: fs-delete-taint
    fs.unlinkSync(digest);
}

function digestSingleQuoteDelete(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest('hex');
    // ok: fs-delete-taint
    fs.unlinkSync(digest);
}

function rawDigestDelete(key: string) {
    const digest = crypto.createHash("sha256").update(key).digest("base64");
    // ruleid: fs-delete-taint
    fs.unlinkSync(digest);
}

// REV-15: server-created mkdtemp fallback cleanup is safe only under the requested-path guard.
import { dirname } from "node:path";
import { tmpdir } from "node:os";

async function rev15SafeTempFallbackCleanup(requestedFilePath?: string) {
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "payload.bin");
    }
    if (requestedFilePath === undefined) {
        // ok: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15SafeNamedDirname(requestedFilePath?: string) {
    const resolvedPath = requestedFilePath ?? path.join(await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "payload.bin");
    if (typeof requestedFilePath === "undefined") {
        // ok: fs-delete-taint
        await disk.rm(dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15SafeElseFallback(requestedFilePath?: string) {
    let resolvedPath: string;
    if (requestedFilePath === undefined) {
        const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "payload.bin");
    } else {
        resolvedPath = requestedFilePath;
    }
    if (requestedFilePath === undefined) {
        // ok: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeAttackerDirname(userPath: string) {
    // ruleid: fs-delete-taint
    await disk.rm(path.dirname(userPath), { recursive: true, force: true });
}

async function rev15UnsafeGuardedOtherPath(requestedFilePath?: string, userPath: string) {
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(userPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeFallbackWithoutGuard(requestedFilePath?: string) {
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "payload.bin");
    }
    // ruleid: fs-delete-taint
    await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
}

async function rev15UnsafeTrailingSubdir(userSubdir: string, requestedFilePath?: string) {
    const resolvedPath = requestedFilePath ?? path.join(await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "sub", userSubdir);
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeDotDotChunk(requestedFilePath?: string) {
    const resolvedPath = requestedFilePath ?? path.join(await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "sub", "../..");
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafePostAssignMutation(userPath: string, requestedFilePath?: string) {
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "payload.bin");
    }
    resolvedPath = userPath;
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeNullishPostAssign(userPath: string, requestedFilePath?: string) {
    let resolvedPath = requestedFilePath ?? path.join(await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "payload.bin");
    resolvedPath = userPath;
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeReqMutation(requestedFilePath?: string) {
    const resolvedPath = requestedFilePath;
    requestedFilePath = undefined;
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

async function rev15UnsafeInvertedOrder(requestedFilePath?: string) {
    let resolvedPath = path.join(await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "payload.bin");
    resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        // ruleid: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
}

const rev15SafeArrow = async (requestedFilePath?: string) => {
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
        const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
        resolvedPath = path.join(tempDir, "nested", "payload.bin");
    }
    if (requestedFilePath === undefined) {
        // ok: fs-delete-taint
        await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
    }
};

class Rev15TempCleaner {
    async clean(requestedFilePath?: string) {
        let resolvedPath = requestedFilePath;
        if (requestedFilePath === undefined) {
            const tempDir = await disk.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
            resolvedPath = path.join(tempDir, "payload.bin");
        }
        if (requestedFilePath === undefined) {
            // ok: fs-delete-taint
            await disk.rm(path.dirname(resolvedPath), { recursive: true, force: true });
        }
    }
}
