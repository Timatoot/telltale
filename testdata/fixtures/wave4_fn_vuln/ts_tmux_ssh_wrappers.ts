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

class Runner {
  async _execPromise(file: string, args: string[]): Promise<string> { return ''; }
  async runViaOsascript(command: string): Promise<string> {
    const script = 'do shell script ' + command;
    return this._execPromise('osascript', ['-e', script]);
  }
}

async function handleRun(args: { command: string }): Promise<string> {
  const command = args.command;
  const fullCommand = 'sh -c ' + command;
  const message = 'run: ' + command;
  const welcomeMessage = message;
  await executeCommand(command);
  await runCommand(fullCommand);
  await herokuRepl.executeCommand(command);
  await executeAdbCommand(command);
  await terminal.shellIntegration.executeCommand(fullCommand);
  await sendCommandToSession('main', welcomeMessage);
  await ssh.execCommand(command);
  const runner = new Runner();
  await runner.runViaOsascript(command);
  await runner._execPromise('osascript', ['-e', fullCommand]);
  return 'ok';
}

const server = new McpServer({ name: 'runner', version: '1.0.0' });
server.tool('run_command', { command: z.string() }, async (args: { command: string }) => {
  const out = await handleRun(args);
  return { content: [{ type: 'text', text: out }] };
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main();
