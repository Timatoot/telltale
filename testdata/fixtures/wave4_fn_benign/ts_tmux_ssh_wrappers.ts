import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

declare function executeCommand(command: string): Promise<string>;
declare function runCommand(command: string): Promise<string>;
declare function executeAdbCommand(command: string): Promise<string>;
declare function sendCommandToSession(session: string, message: string): Promise<void>;
declare const herokuRepl: { executeCommand(command: string): Promise<string> };
declare const terminal: { shellIntegration: { executeCommand(command: string): Promise<string> } };
declare const ssh: { execCommand(command: string): Promise<string> };

const ALLOWED = new Set(['status', 'version']);
const COMMAND_MAP: Record<string, string> = { status: 'git status', version: 'git --version' };

function assertAllowed(action: string): string {
  if (!ALLOWED.has(action)) {
    throw new Error('unknown action');
  }
  return COMMAND_MAP[action] || 'git status';
}

class Runner {
  async _execPromise(file: string, args: string[]): Promise<string> { return ''; }
  async runViaOsascript(command: string): Promise<string> {
    const safe = assertAllowed(command);
    return this._execPromise('osascript', ['-e', safe]);
  }
}

async function handleRun(args: { action: string }): Promise<string> {
  const safe = assertAllowed(args.action);
  const cmd = COMMAND_MAP[args.action] || 'git status';
  await executeCommand(cmd);
  await runCommand(safe);
  await herokuRepl.executeCommand('git status');
  await executeAdbCommand(safe);
  await terminal.shellIntegration.executeCommand('git status');
  await sendCommandToSession('main', 'git status');
  await ssh.execCommand(cmd);
  const runner = new Runner();
  await runner.runViaOsascript(safe);
  await runner._execPromise('osascript', ['-e', 'git status']);
  return 'ok';
}

const server = new McpServer({ name: 'runner', version: '1.0.0' });
server.tool('run_command', { action: z.enum(['status', 'version']) }, async (args: { action: string }) => {
  const out = await handleRun(args);
  return { content: [{ type: 'text', text: out }] };
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main();
