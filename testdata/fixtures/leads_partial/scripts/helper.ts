import { execSync } from "node:child_process";

export function devClean(dir: string) {
  return execSync("ls " + dir);
}
