import * as fs from "node:fs";
import { writeFile } from "node:fs/promises";
import * as fsExtra from "fs-extra";
import * as path from "node:path";

const writeAlias = writeFile;
const BASE = "/srv/data";

export async function writeAliased(name: string, body: string) {
  // ruleid: fs-write-sinks-extra
  await writeAlias(path.join(BASE, name), body, "utf8");
}

export async function writeDynamicImport(name: string, body: string) {
  const { writeFile: wf } = await import("node:fs/promises");
  // ruleid: fs-write-sinks-extra
  await wf(path.join(BASE, name), body, "utf8");
}

export async function writeFsExtra(name: string) {
  // ruleid: fs-write-sinks-extra
  await fsExtra.ensureDir(path.join(BASE, name));
}

const ALLOWED_FILES = ["draft.txt", "notes.txt"];

export async function writeSafeAllowlist(name: string, body: string) {
  if (!ALLOWED_FILES.includes(name)) {
    throw new Error("denied");
  }
  // ok: fs-write-sinks-extra
  await writeAlias(path.join(BASE, name), body, "utf8");
}

export async function writeSafeNumeric(id: string) {
  const safeDir = `job-${parseInt(id, 10)}`;
  // ok: fs-write-sinks-extra
  await fsExtra.ensureDir(path.join(BASE, safeDir));
}

import { fileTypeFromBuffer } from "file-type";

export async function writeSafeRealpathConfined(name: string, body: string) {
  const realRoot = fs.realpathSync("/srv/data");
  const target = fs.realpathSync(path.resolve(realRoot, name));
  if (target !== realRoot && !target.startsWith(realRoot + path.sep)) {
    throw new Error("denied");
  }
  // ok: fs-write-sinks-extra
  await writeAlias(target, body, "utf8");
}

export async function writeSafeFileTypeExt(buf: Uint8Array, body: string) {
  const ft = await fileTypeFromBuffer(buf);
  if (!ft) return;
  // ok: fs-write-sinks-extra
  await writeAlias(path.join(BASE, `out.${ft.ext}`), body, "utf8");
}

declare const db: any;

export async function writeSafeSelectRow(id: string, body: string) {
  const row = await db.query("SELECT path FROM files WHERE id = $1", [id]);
  // ok: fs-write-sinks-extra
  await writeAlias(row.path, body, "utf8");
}
