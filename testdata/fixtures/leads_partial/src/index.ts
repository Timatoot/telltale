import { execFileSync, execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { CustomMcpApp } from "@example/custom-mcp-wrapper";

const app = new CustomMcpApp("partial-leads-fixture");

export function runGit(repo: string) {
  return execSync("git status " + repo);
}

export function queryNode(db: { query: (sql: string) => unknown }, nodeId: string) {
  return db.query("SELECT * FROM nodes WHERE id = '" + nodeId + "'");
}

export function readNote(filePath: string) {
  return readFileSync(filePath, "utf8");
}

export function safeStatus() {
  return execFileSync("git", ["status"]);
}

app.start();
