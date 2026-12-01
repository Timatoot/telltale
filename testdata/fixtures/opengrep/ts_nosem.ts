import * as disk from "node:fs";
import { spawn } from "node:child_process";

export function operations(args: { path: string, encoding: BufferEncoding }) {
    disk.readFileSync(args.path); // nosemgrep
    disk.mkdirSync("notes");
    disk.writeFileSync("notes/log", "sample");
    disk.unlinkSync("notes/log");
    spawn("fixture", []);
    fetch("http://127.0.0.1/");
    return disk.readFileSync("notes/catalog", args.encoding);
}
