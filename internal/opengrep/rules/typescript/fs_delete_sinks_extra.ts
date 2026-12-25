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
