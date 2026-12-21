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

import { promises } from "node:fs";
let letDisk = require("node:fs");
var varDisk = require("fs");
const fspLocal = disk.promises;

// ruleid: fs-write
promises.mkdir("notes");
// ruleid: fs-delete
promises.unlink("old");
// ruleid: fs-overwrite
promises.writeFile("notes/log", "note");
// ruleid: fs-overwrite
promises.writeFile("notes/log", "note", { flag: "w" });
// ruleid: fs-overwrite
promises.writeFileSync("notes/log", "note");
// ruleid: fs-write
asyncFS.writeFile("notes/log", "note", { flag: "wx" });
// ruleid: fs-write
fsp.writeFile("notes/log", "note", { flag: "ax" });
// ruleid: fs-write
disk.writeFileSync("notes/log", "note", { flag: "wx+" });
// ruleid: fs-write
promises.writeFile("notes/log", "note", { flag: "ax+" });
// ruleid: fs-write
promises.open("notes/log", "a");
// ruleid: fs-overwrite
promises.open("notes/log", "w");

// ruleid: fs-write
letDisk.mkdirSync("notes");
// ruleid: fs-overwrite
varDisk.writeFileSync("notes/log", "note");
// ruleid: fs-overwrite
fspLocal.writeFile("notes/log", "note");
// ruleid: fs-delete
fspLocal.unlink("old");
// ruleid: fs-write
fspLocal.mkdir("notes");

// ruleid: fs-overwrite
disk.openSync("notes/log", disk.constants.O_WRONLY | disk.constants.O_CREAT);
// ruleid: fs-write
disk.openSync("notes/log", disk.constants.O_WRONLY | disk.constants.O_CREAT | disk.constants.O_EXCL);
// ruleid: fs-write
disk.openSync("notes/log", disk.constants.O_CREAT | disk.constants.O_APPEND);
// ok: fs-write, fs-overwrite
disk.openSync("notes/log", disk.constants.O_RDONLY);
// ok: fs-write, fs-overwrite
disk.openSync("notes/log", 0);
// ruleid: fs-overwrite
disk.openSync("notes/log", 2);
// ruleid: fs-overwrite
disk.openSync("notes/log", disk.constants.O_CREAT | disk.constants.O_TRUNC);
// ruleid: fs-write
disk.openSync("notes/log", disk.constants.O_WRONLY | disk.constants.O_APPEND);
// ruleid: fs-overwrite
disk.openSync("notes/log", disk.constants.O_WRONLY | disk.constants.O_APPEND | disk.constants.O_TRUNC);

const { writeFile: destructWrite, unlink: destructUnlink, mkdir: destructMkdir, open: destructOpen } = disk.promises;
// ruleid: fs-overwrite
destructWrite("notes/log", "note");
// ruleid: fs-write
destructWrite("notes/log", "note", { flag: "wx" });
// ruleid: fs-delete
destructUnlink("old");
// ruleid: fs-write
destructMkdir("notes");
// ruleid: fs-write
destructOpen("notes/log", "a");
// ruleid: fs-overwrite
destructOpen("notes/log", "w");
// ok: fs-write, fs-overwrite
destructOpen("notes/log", "r");
