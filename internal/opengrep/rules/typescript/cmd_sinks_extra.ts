import * as cp from "node:child_process";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const { execSync } = cp;
const execFileAsync = promisify(execFile);
const ALLOWED = ["status", "version"];

export function runDestructuredExec(cmd: string) {
  // ruleid: cmd-exec-sinks-extra
  return execSync(cmd, { encoding: "utf8" });
}

export async function runPromisifiedGit(ref: string) {
  // ruleid: cmd-arg-sinks-extra
  return execFileAsync("git", ["diff", ref]);
}

export function safeAllowlistedExec(cmd: string) {
  if (cmd !== "status") {
    throw new Error("denied");
  }
  // ok: cmd-exec-sinks-extra
  return execSync(cmd, { encoding: "utf8" });
}

export async function safePromisifiedGit(ref: string) {
  // ok: cmd-arg-sinks-extra
  return execFileAsync("git", ["diff", "--", ref]);
}
