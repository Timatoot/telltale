import { execSync } from "node:child_process";

export function runUtility(cmd: string) {
  return execSync(cmd);
}
