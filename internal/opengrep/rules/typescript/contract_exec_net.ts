import * as proc from "node:child_process";
import { execFile as runFile, spawnSync } from "child_process";
import { runInNewContext as evaluate } from "node:vm";
const child = require("child_process");
const vm = require("vm");

// ruleid: exec
proc.exec("fixture", callback);
// ruleid: exec
child.execSync("fixture");
// ruleid: exec
runFile("fixture", []);
// ruleid: exec
proc.execFileSync("fixture");
// ruleid: exec
child.spawn("fixture", []);
// ruleid: exec
spawnSync("fixture");
// ruleid: exec
child.fork("fixture.js");
// ruleid: exec
eval("1 + 2");
// ruleid: exec
new Function("return 1");
// ruleid: exec
evaluate("1 + 2");
// ruleid: exec
vm.runInThisContext("1 + 2");
// ok: exec
/notes/.exec("fixture");

import * as http from "node:http";
import { get as readURL } from "https";
const plain = require("http");
const secure = require("node:https");
const { connect: dial } = require("node:net");
import tls from "tls";
import { request as send } from "undici";
import client from "axios";
const gotClient = require("got");
import fetchURL from "node-fetch";

// ruleid: network
fetch(url);
// ruleid: network
http.request(url);
// ruleid: network
readURL(url);
// ruleid: network
plain.get(url);
// ruleid: network
secure.request(url);
// ruleid: network
dial(address);
// ruleid: network
tls.connect(address);
// ruleid: network
require("net").createConnection(address);
// ruleid: network
send(url);
// ruleid: network
client(url);
// ruleid: network
client.post(url, data);
// ruleid: network
gotClient.get(url);
// ruleid: network
fetchURL(url);
// ruleid: network
new WebSocket(url);
// ok: network
new Map().get("key");
// ok: network
client.create({ timeout: 1000 });
// ok: network
http.createServer(handler);
