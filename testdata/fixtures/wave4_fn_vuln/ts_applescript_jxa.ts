import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { execSync } from 'node:child_process';
import { z } from 'zod';

type CreateFromUrlResult = { ok: boolean; url: string };

function executeJxa<T>(script: string): T {
  const out = execSync('osascript', ['-l', 'JavaScript', '-e', script], { encoding: 'utf8' });
  return JSON.parse(out) as T;
}

function runJxa(script: string): string {
  return execSync('osascript', ['-l', 'JavaScript', '-e', script], { encoding: 'utf8' });
}

function runAppleScript(script: string): string {
  return execSync('osascript', ['-e', script], { encoding: 'utf8' });
}

function systemEvents(script: string): string {
  return runAppleScript(`tell application "System Events" to ${script}`);
}

function buildOpenScript(url: string, title: string): string {
  return `const app = Application("Safari"); const win = app.windows[0]; win.currentTab.url = "${url}"; win.name = "${title}"; JSON.stringify({ ok: true, url: win.currentTab.url })`;
}

const server = new McpServer({ name: 'mac-bridge', version: '1.0.0' });

server.tool('open_url', { url: z.string(), title: z.string() }, async (args) => {
  const script = buildOpenScript(args.url, args.title);
  const result = executeJxa<CreateFromUrlResult>(script);
  return { content: [{ type: 'text', text: result.ok ? 'opened' : 'failed' }] };
});

server.tool('create_from_url', { url: z.string() }, async (args) => {
  const result = executeJxa<CreateFromUrlResult>(`const app = Application("Safari"); app.openLocation("${args.url}"); JSON.stringify({ ok: true })`);
  return { content: [{ type: 'text', text: result.ok ? 'ok' : 'failed' }] };
});

server.tool('run_applescript', { script: z.string() }, async (args) => {
  const out = runAppleScript(args.script);
  return { content: [{ type: 'text', text: out }] };
});

server.tool('system_events_click', { appName: z.string(), title: z.string() }, async (args) => {
  const out = runJxa(`tell application "System Events" to tell process "${args.appName}" to click button "${args.title}"`);
  return { content: [{ type: 'text', text: out }] };
});

server.tool('system_events', { text: z.string() }, async (args) => {
  const out = systemEvents(args.text);
  return { content: [{ type: 'text', text: out }] };
});

server.tool('osascript_direct', { text: z.string(), path: z.string() }, async (args) => {
  const script = `tell application "Finder" to open POSIX file "${args.path}"`;
  const out = execSync('osascript', ['-e', script], { encoding: 'utf8' });
  const out2 = execSync('osascript', ['-e', `display dialog "${args.text}"`], { encoding: 'utf8' });
  return { content: [{ type: 'text', text: out + out2 }] };
});
