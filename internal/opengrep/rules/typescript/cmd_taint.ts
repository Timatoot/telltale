import * as child from "node:child_process";
import { exec as run, spawnSync } from "child_process";
import { execa, execaCommand } from "execa";
import shell from "shelljs";
import vm from "node:vm";
import { Script as VmScript } from "node:vm";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StdioClientTransport as Transport } from "@modelcontextprotocol/sdk/client/stdio.js";
import * as stdio from "@modelcontextprotocol/sdk/client/stdio.js";

function commands(input: string) {
    // ruleid: cmd-exec
    run(input);
    // ruleid: cmd-exec
    child.execSync(input);
    // ruleid: cmd-exec
    child.spawn("fixture", [input], { shell: true });
    // ruleid: cmd-exec
    spawnSync(input, { shell: true });
    // ruleid: cmd-exec
    child.execFile("sh", ["-c", input]);
    // ruleid: cmd-exec
    child.execFile("fixture", [input], { shell: true }, callback);
    // ruleid: cmd-exec
    execaCommand(input);
    // ruleid: cmd-exec
    execa("fixture", [input], { shell: true });
    // ruleid: cmd-exec
    shell.exec(input);
    // ok: cmd-exec
    child.execFile("fixture", [input]);
    // ok: cmd-exec
    spawnSync("fixture", [input], { shell: false });
    // ok: cmd-exec
    child.exec("fixture", { cwd: input });
    // ok: cmd-exec
    child.spawn("bash", ["-c", "fixture", input]);
    // ok: cmd-exec
    execa("fixture", [input]);
    // ok: cmd-exec
    other.exec(input);
}

const compile = ({ source }) => {
    // ruleid: cmd-eval
    eval(source);
    // ruleid: cmd-eval
    Function("x", source);
    // ruleid: cmd-eval
    new Function(source);
    // ruleid: cmd-eval
    vm.runInNewContext(source, {});
    // ruleid: cmd-eval
    new vm.Script(source).runInNewContext({});
    const executed = new vm.Script(source);
    // ruleid: cmd-eval
    executed.runInContext({});
    // ok: cmd-eval
    new vm.Script(source);
    // ok: cmd-eval
    vm.runInNewContext("x", { x: source });
    // ok: cmd-eval
    new vm.Script("1 + 1").runInNewContext(source);
    const literalScript = new vm.Script("1 + 1");
    // ok: cmd-eval
    literalScript.runInNewContext(source);
};

function compileHelper(src: string) {
    return new vm.Script(src);
}

function crossFunctionAndAlias(code: string) {
    // ruleid: cmd-eval
    compileHelper(code).runInNewContext({});
    const aliased = new VmScript(code);
    // ruleid: cmd-eval
    aliased.runInThisContext();
    // ok: cmd-eval
    new VmScript(code);
}

class Compiler {
    compile(code: string) {
        // ruleid: cmd-eval
        return eval(code);
    }
}

const ALLOWED_CMDS = ["date", "pwd"];

function guardedCommands(cmd: string, other: string, dynamic: string[]) {
    if (!ALLOWED_CMDS.includes(cmd)) throw new Error();
    // ok: cmd-exec
    run(cmd);
    // ruleid: cmd-exec
    run(other);

    if (["date", "pwd"].includes(other)) {
        // ok: cmd-exec
        run(other);
    } else {
        // ruleid: cmd-exec
        run(other);
    }

    if (other === "date") {
        // ok: cmd-exec
        run(other);
    }

    if (!dynamic.includes(other)) return;
    // ruleid: cmd-exec
    run(other);
}

function mutableCommands(cmd: string) {
    const allowed = ["date"];
    allowed.push(cmd);
    if (!allowed.includes(cmd)) return;
    // ruleid: cmd-exec
    run(cmd);
}

function numericCommand(id: string) {
    // ok: cmd-exec
    run(`echo ${parseInt(id, 10)} ${Number(id)}`);
}


function constantLookup(key: string) {
    const sql = "SELECT value FROM records WHERE id = ?";
    const row = db.prepare(sql).get(key);
    // ok: cmd-exec
    run(row.value);
    // ruleid: cmd-exec
    run(key);
}


function constantQuery(key: string) {
    const result = db.query("SELECT value FROM records WHERE id = $1", [key]);
    // ok: cmd-eval
    vm.runInNewContext(result.rows[0].value);
    // ruleid: cmd-eval
    vm.runInNewContext(key);
}

function dynamicLookup(key: string, table: string) {
    const row = db.get("SELECT value FROM " + table + " WHERE id = ?", key);
    // ruleid: cmd-exec
    run(row.value);
}

function multiArgLookup(tenant: string, key: string) {
    const row = db.prepare("SELECT value FROM records WHERE tenant = ? AND id = ?").get(tenant, key);
    // ok: cmd-exec
    run(row.value);
    // ruleid: cmd-exec
    run(key);
}

function stdioLauncher(command: string, arg: string) {
    // ruleid: cmd-exec
    new StdioClientTransport({ command: command, args: ["--stdio"] });
    // ruleid: cmd-exec
    new StdioClientTransport({ command: "node", args: ["server.js", arg] });
    // ruleid: cmd-exec
    new StdioClientTransport({ command: "/usr/bin/bash", args: ["-c", arg] });
    const args = ["server.js", arg];
    // ruleid: cmd-exec
    new StdioClientTransport({ command: "npx", args: args });
    // ok: cmd-exec
    new StdioClientTransport({ command: "node", args: ["server.js", "--stdio"] });
    // ok: cmd-exec
    new StdioClientTransport({ command: "git", args: ["show", arg] });
}


function stdioLauncherVariants(command: string, arg: string) {
    const cmd = "node";
    // ruleid: cmd-exec
    new StdioClientTransport({ command: cmd, args: ["server.js", arg] });
    // ruleid: cmd-exec
    new stdio.StdioClientTransport({ command: cmd, args: ["server.js", arg] });
    // ruleid: cmd-exec
    new Transport({ command: "node", args: ["server.js", arg] });
    // ruleid: cmd-exec
    new StdioClientTransport({ command: "C:\\Tools\\powershell.exe", args: ["-c", arg] });
    // ruleid: cmd-exec
    new StdioClientTransport({ command: "C:\\Tools\\pwsh.exe", args: ["-c", arg] });
    // ruleid: cmd-exec
    new StdioClientTransport({ command: command, args: ["show", arg] });
    // ok: cmd-exec
    new StdioClientTransport({ command: "git", args: ["show", arg] });
}
