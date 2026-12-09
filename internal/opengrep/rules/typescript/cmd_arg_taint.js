const { spawn: start } = require("child_process");
const execa = require("execa");
const puppeteer = require("puppeteer");

module.exports = function (ref) {
    // ruleid: cmd-arg-exec
    start("git", ["show", ref]);
    // ruleid: cmd-arg-exec
    execa("git", ["show", ref]);
    // ruleid: cmd-arg-exec
    puppeteer.launch({ args: [ref] });
    // ok: cmd-arg-exec
    start("git", ["show", "--", ref]);
    // ok: cmd-arg-exec
    puppeteer.launch({ args: [`--author=${ref}`] });
};
