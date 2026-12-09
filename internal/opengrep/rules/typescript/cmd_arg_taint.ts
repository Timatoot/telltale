import { execFile as run, spawnSync } from "node:child_process";
import { execa } from "execa";
import simpleGit from "simple-git";
import { chromium } from "playwright";
import * as playwright from "playwright";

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
