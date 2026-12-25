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
