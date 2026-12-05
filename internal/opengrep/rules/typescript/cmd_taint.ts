import * as child from "node:child_process";
import { exec as run, spawnSync } from "child_process";
import { execa, execaCommand } from "execa";
import shell from "shelljs";
import vm from "node:vm";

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
    new vm.Script(source);
    // ok: cmd-eval
    vm.runInNewContext("x", { x: source });
};

class Compiler {
    compile(code: string) {
        // ruleid: cmd-eval
        return eval(code);
    }
}
