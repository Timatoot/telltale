import * as vm from "node:vm";
import { Script as S } from "node:vm";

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

export function vmScriptInlineUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return new vm.Script(code).runInNewContext({});
}

export function vmScriptAssignedUnsafe(code: string) {
  const script = new vm.Script(code);
  // ruleid: code-eval-bridge
  return script.runInContext({});
}

function compileScript(source: string) {
  return new vm.Script(source);
}

export function vmScriptCrossFunctionUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return compileScript(code).runInNewContext({});
}

export function vmScriptAliasedUnsafe(code: string) {
  const script = new S(code);
  // ruleid: code-eval-bridge
  return script.runInThisContext();
}

export function vmScriptCompileOnly(code: string) {
  // ok: code-eval-bridge
  const script = new vm.Script(code);
  // ok: code-eval-bridge
  const aliased = new S(code);
  return { script, aliased };
}

export function vmScriptLiteralSafe(code: string) {
  const script = new vm.Script("1 + 1");
  // ok: code-eval-bridge
  return script.runInNewContext({}, { data: code });
}

export function vmScriptUserSandboxSafe(userSandbox: Record<string, unknown>) {
  // ok: code-eval-bridge
  new vm.Script("1 + 1").runInNewContext(userSandbox);
  const script = new vm.Script("1 + 1");
  // ok: code-eval-bridge
  return script.runInContext(userSandbox);
}
