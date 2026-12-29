import path from "node:path";

export function loadUnused(): string {
  return path.join(__dirname, "ui", "unused.html");
}
