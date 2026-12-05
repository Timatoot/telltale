import { execSync } from "node:child_process";
export function launch(command) {
  return execSync(command);
}
