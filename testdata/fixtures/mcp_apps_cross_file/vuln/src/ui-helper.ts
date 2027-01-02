import { readFileSync } from "node:fs";
import path from "node:path";

export function loadViewport(): string {
  return readFileSync(path.join(__dirname, "ui", "viewport.html"), "utf8");
}
