import * as disk from "node:fs";
import { spawn } from "node:child_process";

declare const db: { query(text: string, params?: string[]): unknown };

export function operations(args: { path: string, encoding: BufferEncoding }) {
    disk.readFileSync(args.path); // nosemgrep
    disk.mkdirSync("notes");
    disk.writeFileSync("notes/log", "sample");
    disk.unlinkSync("notes/log");
    spawn("fixture", []);
    fetch("http://127.0.0.1/");
    return disk.readFileSync("notes/catalog", args.encoding);
}

export function tainted(text: string) {
    spawn("fixture", [text], { shell: true });
    eval(text);
    disk.writeFileSync(text, "");
    disk.unlinkSync(text);
    fetch(text);
    db.query("SELECT " + text);
}

export function safeOperands(text: string) {
    spawn("fixture", [text]);
    new Function("return 1");
    disk.writeFileSync("notes/log", text);
    disk.rmSync("notes/log", { force: Boolean(text) });
    fetch("http://127.0.0.1/?q=" + text);
    db.query("SELECT ?", [text]);
}
