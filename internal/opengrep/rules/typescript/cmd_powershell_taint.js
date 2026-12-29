const { spawn, spawnSync } = require("node:child_process");
const execa = require("execa");

module.exports = function (input, script) {
    // ruleid: cmd-powershell-exec
    spawn("pwsh", ["-NoProfile", "-Command", input]);
    // ruleid: cmd-powershell-exec
    spawnSync("powershell.exe", ["-EncodedCommand", input]);
    // ruleid: cmd-powershell-exec
    execa("pwsh", ["-Command", input]);
    const escaped = script.replace(/'/g, "''");
    // ruleid: cmd-powershell-exec
    spawnSync("powershell", ["-NoProfile", "-Command", `Write-Output '${escaped}'`]);
    const safe = script.replace(/['\u2018-\u201b]/g, "''");
    // ok: cmd-powershell-exec
    spawnSync("powershell", ["-NoProfile", "-Command", `Write-Output '${safe}'`]);
    // ok: cmd-powershell-exec
    spawnSync("pwsh", ["-NoProfile", "-File", "script.ps1", input]);
};
