import * as fs from "node:fs";
import * as fsExtra from "fs-extra";
import * as path from "node:path";

const streamAlias = fs.createReadStream;
const BASE = "/srv/data";

export function readAliased(name: string) {
  // ruleid: fs-read-sinks-extra
  return streamAlias(path.join(BASE, name));
}

export async function readDynamicImport(name: string) {
  const { readFile: rf } = await import("node:fs/promises");
  // ruleid: fs-read-sinks-extra
  return rf(path.join(BASE, name), "utf8");
}

export async function readFsExtra(name: string) {
  // ruleid: fs-read-sinks-extra
  return fsExtra.readJson(path.join(BASE, name));
}

const ALLOWED_FILES = ["readme.txt", "notes.txt"];

export function readSafeAllowlist(name: string) {
  if (!ALLOWED_FILES.includes(name)) {
    throw new Error("denied");
  }
  // ok: fs-read-sinks-extra
  return streamAlias(path.join(BASE, name));
}

export async function readSafeFixed() {
  // ok: fs-read-sinks-extra
  return fsExtra.readJson("/srv/data/config.json");
}

import { fileTypeFromBuffer } from "file-type";

export function readSafeRealpathConfined(name: string) {
  const realRoot = fs.realpathSync("/srv/data");
  const target = fs.realpathSync(path.resolve(realRoot, name));
  if (target !== realRoot && !target.startsWith(realRoot + path.sep)) {
    throw new Error("denied");
  }
  // ok: fs-read-sinks-extra
  return streamAlias(target);
}

export async function readSafeFileTypeExt(buf: Uint8Array) {
  const ft = await fileTypeFromBuffer(buf);
  if (!ft) return null;
  // ok: fs-read-sinks-extra
  return fsExtra.readJson(path.join(BASE, `template.${ft.ext}`));
}

export async function readUnsafeFileTypeMime(buf: Uint8Array) {
  const ft = await fileTypeFromBuffer(buf);
  if (!ft) return null;
  // ruleid: fs-read-sinks-extra
  return fsExtra.readJson(path.join(BASE, ft.mime));
}

declare const db: any;

export async function readSafeSelectRow(id: string) {
  const row = await db.query("SELECT path FROM files WHERE id = $1", [id]);
  // ok: fs-read-sinks-extra
  return fsExtra.readJson(row.path);
}
