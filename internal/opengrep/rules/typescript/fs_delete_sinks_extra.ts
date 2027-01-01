import * as fs from "node:fs";
import { rm } from "node:fs/promises";
import * as fsExtra from "fs-extra";
import * as path from "node:path";

const removeAlias = rm;
const fsp = fs.promises;
const BASE = "/srv/data";

export async function deleteAliased(name: string) {
  // ruleid: fs-delete-sinks-extra
  await removeAlias(path.join(BASE, name));
}

export async function deletePromisesAlias(name: string) {
  // ruleid: fs-delete-sinks-extra
  await fsp.unlink(path.join(BASE, name));
}

export async function deleteDynamicImport(name: string) {
  const { unlink: del } = await import("node:fs/promises");
  // ruleid: fs-delete-sinks-extra
  await del(path.join(BASE, name));
}

export async function deleteFsExtra(name: string) {
  // ruleid: fs-delete-sinks-extra
  await fsExtra.remove(path.join(BASE, name));
}

const ALLOWED_FILES = ["old.tmp", "cache.tmp"];

export async function deleteSafeAllowlist(name: string) {
  if (!ALLOWED_FILES.includes(name)) {
    throw new Error("denied");
  }
  // ok: fs-delete-sinks-extra
  await removeAlias(path.join(BASE, name));
}

export async function deleteSafeNumeric(id: string) {
  const safeName = `${parseInt(id, 10)}.tmp`;
  // ok: fs-delete-sinks-extra
  await fsExtra.remove(path.join(BASE, safeName));
}

// REV-15: server-created mkdtemp fallback cleanup is safe only under the requested-path guard.
import { tmpdir } from "node:os";

export async function deleteSafeTempFallback(requestedFilePath?: string) {
  let resolvedPath = requestedFilePath;
  if (requestedFilePath === undefined) {
    const tempDir = await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
    resolvedPath = path.join(tempDir, "payload.bin");
  }
  if (requestedFilePath === undefined) {
    // ok: fs-delete-sinks-extra
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}

export async function deleteSafeTempFallbackFsExtra(requestedFilePath?: string) {
  let resolvedPath = requestedFilePath;
  if (requestedFilePath === undefined) {
    const tempDir = await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
    resolvedPath = path.join(tempDir, "payload.bin");
  }
  if (requestedFilePath === undefined) {
    // ok: fs-delete-sinks-extra
    await fsExtra.remove(path.dirname(resolvedPath));
  }
}

export async function deleteUnsafeAttackerDirname(userPath: string) {
  // ruleid: fs-delete-sinks-extra
  await removeAlias(path.dirname(userPath), { recursive: true, force: true });
}

export async function deleteUnsafeAttackerFsExtra(userPath: string) {
  // ruleid: fs-delete-sinks-extra
  await fsExtra.remove(path.dirname(userPath));
}

export async function deleteUnsafeTrailingSubdir(userSubdir: string, requestedFilePath?: string) {
  const resolvedPath = requestedFilePath ?? path.join(await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-")), "sub", userSubdir);
  if (requestedFilePath === undefined) {
    // ruleid: fs-delete-sinks-extra
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}

export async function deleteUnsafePostAssign(userPath: string, requestedFilePath?: string) {
  let resolvedPath = requestedFilePath;
  if (requestedFilePath === undefined) {
    const tempDir = await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
    resolvedPath = path.join(tempDir, "payload.bin");
  }
  resolvedPath = userPath;
  if (requestedFilePath === undefined) {
    // ruleid: fs-delete-sinks-extra
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}

export async function deleteUnsafeReqMutation(requestedFilePath?: string) {
  const resolvedPath = requestedFilePath;
  requestedFilePath = undefined;
  if (requestedFilePath === undefined) {
    // ruleid: fs-delete-sinks-extra
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
}

export const deleteSafeTempFallbackArrow = async (requestedFilePath?: string) => {
  let resolvedPath = requestedFilePath;
  if (requestedFilePath === undefined) {
    const tempDir = await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
    resolvedPath = path.join(tempDir, "sub", "payload.bin");
  }
  if (requestedFilePath === undefined) {
    // ok: fs-delete-sinks-extra
    await removeAlias(path.dirname(resolvedPath), { recursive: true, force: true });
  }
};

export class DeleteSafeTempCleaner {
  async run(requestedFilePath?: string) {
    let resolvedPath = requestedFilePath;
    if (requestedFilePath === undefined) {
      const tempDir = await fs.promises.mkdtemp(path.join(tmpdir(), "mcp-temp-"));
      resolvedPath = path.join(tempDir, "payload.bin");
    }
    if (requestedFilePath === undefined) {
      // ok: fs-delete-sinks-extra
      await fsExtra.remove(path.dirname(resolvedPath));
    }
  }
}

import { fileTypeFromBuffer } from "file-type";

export async function deleteSafeRealpathConfined(name: string) {
  const realRoot = fs.realpathSync("/srv/data");
  const target = fs.realpathSync(path.resolve(realRoot, name));
  if (target !== realRoot && !target.startsWith(realRoot + path.sep)) {
    throw new Error("denied");
  }
  // ok: fs-delete-sinks-extra
  await removeAlias(target);
}

export async function deleteSafeFileTypeExt(buf: Uint8Array) {
  const ft = await fileTypeFromBuffer(buf);
  if (!ft) return;
  // ok: fs-delete-sinks-extra
  await fsExtra.remove(path.join(BASE, `cache.${ft.ext}`));
}

declare const db: any;

export async function deleteSafeSelectRow(id: string) {
  const row = await db.query("SELECT path FROM files WHERE id = $1", [id]);
  // ok: fs-delete-sinks-extra
  await fsExtra.remove(row.path);
}
