import * as vm from "node:vm";

const ALLOWED_MODULES = ["./safe-a.js", "./safe-b.js"];

export async function dynamicImportUnsafe(specifier: string) {
  // ruleid: code-eval-bridge
  return import(specifier);
}

export function vmContextUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return vm.runInNewContext(code, {});
}

export function scriptBridgeUnsafe(bridge: any, script: string) {
  // ruleid: code-eval-bridge
  return bridge.executeScript(script);
}

export async function dynamicImportSafe(specifier: string) {
  if (!ALLOWED_MODULES.includes(specifier)) {
    throw new Error("denied");
  }
  // ok: code-eval-bridge
  return import(specifier);
}

export function vmContextStatic() {
  // ok: code-eval-bridge
  return vm.runInNewContext("1 + 1", {});
}
