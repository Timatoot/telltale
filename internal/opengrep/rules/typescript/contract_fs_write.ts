import * as disk from "node:fs";
import fsp from "fs/promises";
import { promises as asyncFS, chmod as changeMode } from "fs";
const files = require("fs");
const { copyFile: copy, rmdir } = require("node:fs/promises");

// ruleid: fs-write
disk.mkdirSync("notes");
// ruleid: fs-write
changeMode("notes", 0o700, callback);
// ruleid: fs-write
fsp.appendFile("notes/log", "note");
// ruleid: fs-write
files.open("notes/log", "a", callback);
// ruleid: fs-write
asyncFS.open("notes/log", "ax");
// ruleid: fs-write
disk.openSync("notes/log", "wx");
// ruleid: fs-delete
files.unlinkSync("old");
// ruleid: fs-delete
disk.promises.rm("old");
// ruleid: fs-delete
rmdir("notes");
// ruleid: fs-overwrite
asyncFS.writeFile("notes/log", "note");
// ruleid: fs-overwrite
copy("notes/a", "notes/b");
// ruleid: fs-overwrite
files.renameSync("notes/a", "notes/b");
// ruleid: fs-overwrite
fsp.cp("notes", "backup");
// ruleid: fs-overwrite
disk.truncate("notes/log", 0, callback);
// ruleid: fs-overwrite
disk.createWriteStream("notes/log");
// ruleid: fs-overwrite
files.openSync("notes/log", "r+");
// ruleid: fs-overwrite
fsp.open("notes/log", "w");
// ruleid: fs-overwrite
disk.promises.open("notes/log", "w+");
// ok: fs-write, fs-overwrite
disk.openSync("notes/log", "r");
// ok: fs-delete
catalog.rm("notes");
// ok: fs-write
catalog.mkdirSync("notes");
// ok: fs-overwrite
record("notes", "w", files.openSync("notes/log", "r"));
