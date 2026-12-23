import * as vm from 'node:vm';

const { Script, createContext } = vm;

export function executeInSandbox(code: string, timeoutMs = 1000): unknown {
  const sandbox: Record<string, unknown> = { console };
  const context = createContext(sandbox, { timeout: timeoutMs });
  const script = new Script(code, { filename: 'mcp-tool.js' });
  return script.runInContext(context, { timeout: timeoutMs });
}
