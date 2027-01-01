import * as vm from "node:vm";
import { Script as S } from "node:vm";
import serialize from "node-serialize";
import ejs from "ejs";
import pug from "pug";
import nunjucks from "nunjucks";
import { NodeVM, VM } from "vm2";
import ivm from "isolated-vm";

declare const pyodide: { runPython(code: string): unknown; runPythonAsync(code: string): Promise<unknown> };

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

export function nodeSerializeUnsafe(payload: string) {
  // ruleid: code-eval-bridge
  return serialize.unserialize(payload);
}

export function nodeSerializeStaticSafe() {
  // ok: code-eval-bridge
  return serialize.unserialize('{"safe":true}');
}

export function ejsTaintedTemplate(tpl: string) {
  // ruleid: code-eval-bridge
  return ejs.render(tpl, { name: "world" });
}

export function ejsStaticTemplateTaintedContext(userInput: string) {
  // ok: code-eval-bridge
  return ejs.render("Hello <%= name %>", { name: userInput });
}

export function pugTaintedTemplate(tpl: string) {
  // ruleid: code-eval-bridge
  return pug.render(tpl, { name: "world" });
}

export function pugStaticTemplateTaintedContext(userInput: string) {
  // ok: code-eval-bridge
  return pug.render("p= name", { name: userInput });
}

export function nunjucksTaintedTemplate(tpl: string) {
  // ruleid: code-eval-bridge
  return nunjucks.renderString(tpl, { name: "world" });
}

export function nunjucksStaticTemplateTaintedContext(userInput: string) {
  // ok: code-eval-bridge
  return nunjucks.renderString("Hello {{ name }}", { name: userInput });
}

export async function pyodideAsyncUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return pyodide.runPythonAsync(code);
}

export function pyodideSyncUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return pyodide.runPython(code);
}

export function pyodideStaticSafe() {
  // ok: code-eval-bridge
  return pyodide.runPython("1 + 1");
}

export function vm2NodeVmInlineUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return new NodeVM({ sandbox: {} }).run(code);
}

export function vm2VmInlineUnsafe(code: string) {
  // ruleid: code-eval-bridge
  return new VM({ sandbox: {} }).run(code);
}

export function vm2NodeVmAssignedUnsafe(code: string) {
  const nodeVm = new NodeVM({ sandbox: {} });
  // ruleid: code-eval-bridge
  return nodeVm.run(code);
}

export function vm2VmAssignedUnsafe(code: string) {
  const sandboxVm = new VM({ sandbox: {} });
  // ruleid: code-eval-bridge
  return sandboxVm.run(code);
}

export function vm2StaticSafe() {
  // ok: code-eval-bridge
  return new NodeVM({ sandbox: {} }).run("1 + 1");
}

export async function isolatedCompileScriptUnsafe(code: string) {
  const isolate = new ivm.Isolate({ memoryLimit: 128 });
  // ruleid: code-eval-bridge
  return isolate.compileScript(code);
}

export async function isolatedEvalUnsafe(context: any, code: string) {
  // ruleid: code-eval-bridge
  return context.eval(code);
}

export function isolatedStaticSafe() {
  const isolate = new ivm.Isolate({ memoryLimit: 128 });
  // ok: code-eval-bridge
  return isolate.compileScript("1 + 1");
}
