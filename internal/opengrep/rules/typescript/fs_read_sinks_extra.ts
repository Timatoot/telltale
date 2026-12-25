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
