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

export async function runPromisifiedDocker(ref: string) {
  // ruleid: cmd-arg-sinks-extra
  return execFileAsync("docker", ["logs", ref]);
}

export async function runPromisifiedPodman(ref: string) {
  // ruleid: cmd-arg-sinks-extra
  return execFileAsync("podman", ["inspect", ref]);
}

export async function runPromisifiedKubectl(ref: string) {
  // ruleid: cmd-arg-sinks-extra
  return execFileAsync("kubectl", ["get", "pod", ref]);
}

export async function safePromisifiedDockerDoubleDash(ref: string) {
  // ok: cmd-arg-sinks-extra
  return execFileAsync("docker", ["logs", "--", ref]);
}

export async function safePromisifiedKubectlDoubleDash(ref: string) {
  // ok: cmd-arg-sinks-extra
  return execFileAsync("kubectl", ["get", "pod", "--", ref]);
}

export async function guardedPromisifiedDockerHex(ref: string) {
  if (!/^[0-9a-f]{12,64}$/.test(ref)) return "";
  // ok: cmd-arg-sinks-extra
  return execFileAsync("docker", ["logs", ref]);
}

export async function guardedPromisifiedPodmanLeadingDash(ref: string) {
  if (ref.startsWith("-")) return "";
  // ok: cmd-arg-sinks-extra
  return execFileAsync("podman", ["inspect", ref]);
}

export async function guardedPromisifiedDockerCombined(ref: string) {
  if (ref.startsWith("-") || !/^[a-z0-9-]+$/.test(ref)) return "";
  // ok: cmd-arg-sinks-extra
  return execFileAsync("docker", ["logs", ref]);
}

export async function guardedPromisifiedKubectlCombinedReversed(ref: string) {
  if (!/^[a-z0-9-]+$/.test(ref) || ref.startsWith("-")) return "";
  // ok: cmd-arg-sinks-extra
  return execFileAsync("kubectl", ["get", "pod", ref]);
}

declare const db: any;

export async function safeSelectRowExec(id: string) {
  const row = await db.query("SELECT cmd FROM jobs WHERE id = $1", [id]);
  // ok: cmd-exec-sinks-extra
  return execSync(row.cmd, { encoding: "utf8" });
}
