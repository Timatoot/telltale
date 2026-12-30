import * as cp from "node:child_process";
import { execFile as runFile, spawnSync } from "node:child_process";
import { execFileSync } from "child_process";
import execa, { execaSync as runExecaSync } from "execa";

const { spawn: spawnAlias } = require("node:child_process");

export function unescapedCommand(input: string) {
    // ruleid: cmd-powershell-exec
    spawnSync("powershell.exe", ["-NoProfile", "-Command", input]);
    // ruleid: cmd-powershell-exec
    cp.spawn("pwsh", ["-Command", input]);
    // ruleid: cmd-powershell-exec
    runFile("/usr/bin/pwsh", ["-NoProfile", "-Command", input]);
    // ruleid: cmd-powershell-exec
    spawnAlias("powershell", ["-Command", input]);
    // ruleid: cmd-powershell-exec
    execFileSync("pwsh", ["-EncodedCommand", input]);
    // ruleid: cmd-powershell-exec
    require("node:child_process").execFileSync("pwsh", ["-EncodedCommand", input]);
    // ruleid: cmd-powershell-exec
    execa("pwsh", ["-NoProfile", "-Command", input]);
    // ruleid: cmd-powershell-exec
    runExecaSync("powershell", ["-EncodedCommand", input]);
}

export function weakAsciiEscape(script: string) {
    const escaped = script.replace(/'/g, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("powershell", ["-NoProfile", "-Command", `Write-Output '${escaped}'`]);
}

export function partialUnicodeEscape(script: string) {
    const partial = script.replace(/['\u2018\u2019]/g, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${partial}'`]);
    const nonGlobal = script.replace(/['\u2018-\u201b]/, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${nonGlobal}'`]);
}

export function fullUnicodeEscape(script: string) {
    const escaped = script.replace(/['\u2018-\u201b]/g, "''");
    // ok: cmd-powershell-exec
    spawnSync("powershell", ["-Command", `Write-Output '${escaped}'`]);
    const escapedLiteral = script.replace(/[‘’‚‛']/g, "''");
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${escapedLiteral}'`]);
    const escapedAll = script.replaceAll(/['\u2018\u2019\u201A\u201B]/g, "''");
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${escapedAll}'`]);
    const escapedNormalized = script.replace(/['\u2018\u2019\u201a\u201b]/g, "");
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${escapedNormalized}'`]);
}

export function safeParameterization(value: string) {
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-NoProfile", "-File", "/workspace/run.ps1", value]);
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-File", "script.ps1", "-Command", value]);
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", "Write-Output $env:VALUE"], { env: { ...process.env, VALUE: value } });
    // ok: cmd-powershell-exec
    spawnSync("echo", ["-Command", value]);
}

export function reviewBypassRegressions(script: string) {
    const negated = script.replace(/[^'\u2018-\u201b]/g, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${negated}'`]);

    const anchored = script.replace(/^['\u2018-\u201b]/g, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output '${anchored}'`]);

    const escaped = script.replace(/['\u2018-\u201b]/g, "''");
    // Double-quoted interpolation allows $(...) / backtick execution.
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output "${escaped}"`]);
    // Unquoted interpolation allows command chaining (; calc).
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", `Write-Output ${escaped}`]);
    // -EncodedCommand is base64-decoded, not single-quoted.
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", ["-EncodedCommand", escaped]);

    // Variable argv array and abbreviated flags must still fire.
    const args = ["-co", script];
    // ruleid: cmd-powershell-exec
    spawnSync("pwsh", args);
}

export function shellModeUsesShellRule(input: string) {
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-Command", input], { shell: true });
}
