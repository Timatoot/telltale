const { exec: run, spawn } = require("child_process");
const { Script } = require("node:vm");
const { appendFile } = require("fs/promises");
const { emptyDir: clean } = require("fs-extra");
const { get } = require("node:https");
const execa = require("execa");

exports.handle = function ({ value }) {
    // ruleid: cmd-exec
    run(value);
    // ruleid: cmd-exec
    spawn("bash", ["-c", value]);
    // ruleid: cmd-exec
    execa("sh", ["-c", value]);
    // ok: cmd-exec
    spawn("fixture", [value]);
    // ruleid: cmd-eval
    new Script(value);
    // ok: cmd-eval
    new Script("42", { filename: value });
    // ruleid: fs-write-taint
    appendFile(value, "");
    // ok: fs-write-taint
    appendFile("notes", value);
    // ruleid: fs-delete-taint
    clean(value);
    // ok: fs-delete-taint
    clean("notes");
    // ruleid: ssrf-url
    get(value);
    // ok: ssrf-url
    get("http://127.0.0.1/?q=" + value);
    // ruleid: sql-query
    db.query("SELECT " + value);
    // ok: sql-query
    db.query("SELECT ?", [value]);
};

let disk = require("node:fs");
class Notes {
    save(name) {
        // ruleid: fs-write-taint
        disk.writeFileSync(name, "");
    }
}
