import { execFile as run, spawnSync } from "node:child_process";
import { execa } from "execa";
import simpleGit from "simple-git";
import { chromium } from "playwright";
import * as playwright from "playwright";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StdioClientTransport as Transport } from "@modelcontextprotocol/sdk/client/stdio.js";
import * as stdio from "@modelcontextprotocol/sdk/client/stdio.js";

export function argv(ref: string, other: string) {
    // ruleid: cmd-arg-exec
    run("/usr/bin/git", ["diff", ref]);
    // ruleid: cmd-arg-exec
    spawnSync("git", ["show", `${ref}:README.md`]);
    // ruleid: cmd-arg-exec
    execa("git", ["show", ref + ":README.md"]);
    // ruleid: cmd-arg-exec
    run("git", [`--upload-pack=${ref}`]);
    // ruleid: cmd-arg-exec
    run("git", ["-c", ref], { shell: false });
    // ruleid: cmd-arg-exec
    run("find", ["--", ref]);
    // ruleid: cmd-arg-exec
    run("git", [ref, "--", other]);
    // ok: cmd-arg-exec
    run("git", ["--", ref]);
    // ok: cmd-arg-exec
    run("git", ["log", `--grep=${ref}`, "--format=" + ref]);
    // ok: cmd-arg-exec
    run("echo", [ref]);
    // ok: cmd-arg-exec
    run("git", [ref], { shell: true });
    // ok: cmd-arg-exec
    run("sh", ["-c", ref]);
    // ok: cmd-arg-exec
    run("git", [String(Number(ref))]);
}

export function guarded(ref: string, other: string) {
    if (ref.startsWith("-")) {
        throw new Error("Invalid argument");
    }
    // ok: cmd-arg-exec
    run("git", [ref]);
    // ruleid: cmd-arg-exec
    run("git", [other]);
}

export function allowed(ref: string) {
    const allowed = ["main", "stable"];
    if (!allowed.includes(ref)) return;
    // ok: cmd-arg-exec
    run("git", [ref]);
}

export function wrapped(ref: string) {
    const git = simpleGit();
    // ruleid: cmd-arg-exec
    git.raw(["show", ref]);
    // ruleid: cmd-arg-exec
    git.clone(ref, "workspace");
    // ruleid: cmd-arg-exec
    git.fetch("origin", "main", [ref]);
    // ok: cmd-arg-exec
    git.diff(["--", ref]);
    // ruleid: cmd-arg-exec
    chromium.launch({ args: ["--", ref] });
    // ruleid: cmd-arg-exec
    chromium.launchPersistentContext("profile", { args: [ref] });
    // ruleid: cmd-arg-exec
    playwright.firefox.launch({ args: [ref] });
}

export function regexGuard(ref: string) {
    if (!/^[A-Za-z0-9_./][A-Za-z0-9_./-]*$/.test(ref)) return;
    // ok: cmd-arg-exec
    run("git", [ref]);
}

export function flagValue(ref: string) {
    if (ref.startsWith("-")) return;
    // ruleid: cmd-arg-exec
    run("git", ["-c", ref]);
}

export function reassigned(ref: string, other: string) {
    if (ref.startsWith("-")) return;
    ref = other;
    // ruleid: cmd-arg-exec
    run("git", [ref]);
}

export function unknownExecutable(git: string, ref: string) {
    // ok: cmd-arg-exec
    run(git, [ref]);
}

import { execaSync as runSync } from "execa";
import legacyExeca from "execa";
export function synchronousArguments(ref: string) {
    // ruleid: cmd-arg-exec
    runSync("git", ["diff", ref]);
    // ruleid: cmd-arg-exec
    legacyExeca.sync("git", ["diff", ref]);
    // ok: cmd-arg-exec
    runSync("git", ["diff", "--", ref]);
    // ok: cmd-arg-exec
    legacyExeca.sync("git", [ref], {shell: true});
}

export function pathAllowlist(ref: string) {
    if (!["feature/x", "release+1", "user@host", "main~1"].includes(ref)) return;
    // ok: cmd-arg-exec
    run("git", [ref]);
}

export function sensitivePrefixes(ref: string) {
    // ruleid: cmd-arg-exec
    run("curl", [`-K${ref}`]);
    // ruleid: cmd-arg-exec
    run("git", ["--upload-pac=" + ref]);
    // ruleid: cmd-arg-exec
    run("tar", [`--checkpoint-a=${ref}`]);
    // ok: cmd-arg-exec
    run("git", ["--format=" + ref]);
}

export function guardCopy(ref: string) {
    if (ref.startsWith("-")) return;
    const copied = ref;
    // ruleid: cmd-arg-exec
    run("git", ["-c", copied]);
}

export function unrelatedFlag(ref: string) {
    if (ref.startsWith("-")) return;
    // ok: cmd-arg-exec
    run("git", ["-c", "fixture=value", ref]);
}

export function guardedCombined(ref: string) {
    if (ref.startsWith("-")) return;
    // ruleid: cmd-arg-exec
    run("git", [`--upload-pack=${ref}`]);
}

export function guardedResult(ref: string) {
    if (ref.startsWith("-")) throw new Error("invalid argument");
    // ok: cmd-arg-exec
    const output = run("git", ["diff", ref]);
    return output;
}

export function guardedSensitiveAbbreviation(ref: string) {
    if (ref.startsWith("-")) return;
    // ruleid: cmd-arg-exec
    run("git", ["--upload-pac", ref]);
}

export function guardedLegacyExeca(ref: string) {
    if (ref.startsWith("-")) return;
    // ok: cmd-arg-exec
    return legacyExeca.sync("git", ["diff", ref]);
}


export function simpleGitGuards(ref: string) {
  const git = simpleGit();
  // ruleid: cmd-arg-exec
  git.raw(["show", ref]);
  // ruleid: cmd-arg-exec
  git.clone(ref, "workspace");
  if (ref.startsWith("-")) {
    throw new Error("Invalid argument");
  }
  // ok: cmd-arg-exec
  git.raw(["show", ref]);
  // ok: cmd-arg-exec
  git.clone(ref, "workspace");
}

export function simpleGitCompoundGuard(ref: string) {
  const git = simpleGit();
  if (ref && ref.startsWith("-")) {
    return;
  }
  // ok: cmd-arg-exec
  git.raw(["show", ref]);
}

export function simpleGitRegexGuard(ref: string) {
  const git = simpleGit();
  if (!/^[A-Za-z0-9_./][A-Za-z0-9_./-]*$/.test(ref)) {
    throw new Error("Invalid argument");
  }
  // ok: cmd-arg-exec
  git.raw(["show", ref]);
}

export function simpleGitMessage(ref: string) {
  const git = simpleGit();
  // ok: cmd-arg-exec
  git.raw(["commit", "-m", ref]);
  // ok: cmd-arg-exec
  git.raw(["commit", "--message", ref]);
  // ruleid: cmd-arg-exec
  git.raw(["log", "-m", ref]);
}

export function simpleGitHelperBetween(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) {
    throw new Error("Invalid argument");
  }
  logSomething(ref);
  // ok: cmd-arg-exec
  git.raw(["show", ref]);
}

function logSomething(value: string): void {
  console.log(value);
}

function _resolveSafeRevision(ref: string): string {
  return ref;
}

export function simpleGitCrossFunctionGuard(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) {
    throw new Error("Invalid argument");
  }
  const resolved = _resolveSafeRevision(ref);
  // ok: cmd-arg-exec
  return git.raw(["show", resolved]);
}

export function simpleGitCrossFunctionUnguarded(ref: string) {
  const git = simpleGit();
  const resolved = _resolveSafeRevision(ref);
  // ruleid: cmd-arg-exec
  return git.raw(["show", resolved]);
}

function joinPair(a: string, b: string): string {
  return `${a}:${b}`;
}

export function guardedAlongsideTainted(checkedRef: string, evilRef: string) {
  if (checkedRef.startsWith("-")) throw new Error("Invalid argument");
  const out = joinPair(checkedRef, evilRef);
  // ruleid: cmd-arg-exec
  run("git", [out]);
}

export function guardedAlongsideLiteral(checkedRef: string) {
  if (checkedRef.startsWith("-")) return;
  const out = joinPair(checkedRef, "safe");
  // ok: cmd-arg-exec
  return run("git", [out]);
}

export function guardedBracelessReturn(ref: string) {
  if (ref.startsWith("-")) return;
  // ok: cmd-arg-exec
  return run("git", ["diff", ref]);
}

export function guardedBracelessRegex(ref: string) {
  if (!/^[A-Za-z0-9_./][A-Za-z0-9_./-]*$/.test(ref)) throw new Error("Invalid argument");
  // ok: cmd-arg-exec
  return run("git", ["diff", ref]);
}

export function guardedReturnAttachedFlag(ref: string) {
  if (ref.startsWith("-")) return;
  // ruleid: cmd-arg-exec
  return run("git", [`--upload-pack=${ref}`]);
}

export function guardedReturnReceivePack(ref: string) {
  if (ref.startsWith("-")) return;
  // ruleid: cmd-arg-exec
  return run("git", ["--receive-pack", ref]);
}

export function simpleGitVariadicFlagBypass(ref: string) {
  const git = simpleGit();
  if (ref.startsWith("-")) return;
  // ruleid: cmd-arg-exec
  return git.clone("--upload-pack", ref, "workspace");
}

export function gitMessagePositionalChecks(ref: string) {
  const git = simpleGit();
  // ok: cmd-arg-exec
  run("git", ["-C", "/srv/repo", "commit", "-m", ref]);
  // ok: cmd-arg-exec
  git.raw(["-C", "/srv/repo", "commit", "-m", ref]);
  // ruleid: cmd-arg-exec
  run("git", ["stash", "list", "-m", ref]);
  // ruleid: cmd-arg-exec
  git.log(["commit", "-m", ref]);
}

export function stdioClientArgs(ref: string) {
    // ruleid: cmd-arg-exec
    new StdioClientTransport({ command: "git", args: ["show", ref] });
    // ruleid: cmd-arg-exec
    new StdioClientTransport({ command: "/usr/bin/curl", args: [`--upload-file=${ref}`] });
    const args = ["show", ref];
    // ruleid: cmd-arg-exec
    new StdioClientTransport({ command: "git", args: args });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "node", args: ["server.js", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "/usr/bin/python3", args: ["server.py", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "git", args: ["show", "--", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "git", args: ["show", "main"] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: ref, args: ["--stdio"] });
}


export function stdioClientVariants(ref: string, binary: string) {
    const command = "git";
    // ruleid: cmd-arg-exec
    new StdioClientTransport({ command: command, args: ["show", ref] });
    // ruleid: cmd-arg-exec
    new stdio.StdioClientTransport({ command: command, args: ["show", ref] });
    // ruleid: cmd-arg-exec
    new Transport({ command: "git", args: ["show", ref] });
    // ruleid: cmd-arg-exec
    new stdio.StdioClientTransport({ command: "git", args: ["show", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: binary, args: ["show", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "C:\\Tools\\powershell.exe", args: ["-c", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "bash", args: ["-c", ref] });
}

export function containerCliArgs(ref: string) {
    // ruleid: cmd-arg-exec
    run("docker", ["logs", ref]);
    // ruleid: cmd-arg-exec
    spawnSync("podman", ["inspect", ref]);
    // ruleid: cmd-arg-exec
    execa("kubectl", ["get", "pod", ref]);
    // ruleid: cmd-arg-exec
    run("docker", [ref, "--"]);
    // ok: cmd-arg-exec
    run("docker", ["logs", "--", ref]);
    // ok: cmd-arg-exec
    run("podman", ["inspect", "--", ref]);
    // ok: cmd-arg-exec
    run("kubectl", ["get", "pod", "--", ref]);
}

export function containerCliGuards(ref: string) {
    if (ref.startsWith("-")) return;
    // ok: cmd-arg-exec
    run("docker", ["logs", ref]);
    // ok: cmd-arg-exec
    run("podman", ["inspect", ref]);
}

export function containerHexGuard(ref: string) {
    if (!/^[0-9a-f]{12,64}$/.test(ref)) return;
    // ok: cmd-arg-exec
    run("docker", ["logs", ref]);
}

export function containerNameGuard(ref: string) {
    if (!/^[a-z0-9][a-z0-9-]*$/.test(ref)) return;
    // ok: cmd-arg-exec
    run("kubectl", ["get", "pod", ref]);
}

export function containerCombinedGuard(ref: string) {
    if (ref.startsWith("-") || !/^[a-z0-9-]+$/.test(ref)) throw new Error("invalid argument");
    // ok: cmd-arg-exec
    run("docker", ["logs", ref]);
}

export function containerCombinedGuardReversed(ref: string) {
    if (!/^[a-z0-9-]+$/.test(ref) || ref.startsWith("-")) return;
    // ok: cmd-arg-exec
    run("kubectl", ["get", "pod", ref]);
}

export function containerBareHyphenRegexNotSanitized(ref: string) {
    if (!/^[a-z0-9-]+$/.test(ref)) throw new Error("invalid argument");
    // ruleid: cmd-arg-exec
    run("docker", ["logs", ref]);
}

export function containerStdioArgs(ref: string) {
    // ruleid: cmd-arg-exec
    new StdioClientTransport({ command: "docker", args: ["logs", ref] });
    // ok: cmd-arg-exec
    new StdioClientTransport({ command: "docker", args: ["logs", "--", ref] });
}
