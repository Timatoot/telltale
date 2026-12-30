import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";

export class AnkiClient {
  invoke(cmd: string) {
    return execSync(cmd);
  }

  readNote(path: string) {
    return readFileSync(path);
  }
}
