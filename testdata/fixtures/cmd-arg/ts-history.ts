import { execFile as run } from "node:child_process";

export function history(ref: string) {
    return run("/usr/bin/git", ["log", ref, ref]);
}

export function pinnedHistory(ref: string) {
    return run("git", ["log", "--", ref]);
}
