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
  return runAppleScript(script);
}

const server = new McpServer({ name: 'mac-bridge-safe', version: '1.0.0' });

server.tool('open_url', { action: z.enum(['openFinder', 'openSafari']) }, async (args) => {
  let script = 'tell application "Finder" to activate';
  if (args.action === 'openSafari') {
    script = 'tell application "Safari" to activate';
  } else if (args.action !== 'openFinder') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const result = executeJxa<CreateFromUrlResult>(script);
  return { content: [{ type: 'text', text: result.ok ? 'ok' : 'failed' }] };
});

server.tool('create_from_url', { action: z.enum(['openSafari']) }, async (args) => {
  if (args.action !== 'openSafari') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const result = executeJxa<CreateFromUrlResult>('const app = Application("Safari"); app.activate(); JSON.stringify({ ok: true })');
  return { content: [{ type: 'text', text: result.ok ? 'ok' : 'failed' }] };
});

server.tool('run_applescript', { action: z.enum(['frontApp']) }, async (args) => {
  if (args.action !== 'frontApp') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const out = runAppleScript('tell application "System Events" to get name of first process whose frontmost is true');
  return { content: [{ type: 'text', text: out }] };
});

server.tool('system_events_click', { action: z.enum(['clickOk']) }, async (args) => {
  if (args.action !== 'clickOk') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const out = runJxa('tell application "System Events" to click button "OK" of window 1');
  return { content: [{ type: 'text', text: out }] };
});

server.tool('system_events', { action: z.enum(['frontApp']) }, async (args) => {
  if (args.action !== 'frontApp') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const out = systemEvents('tell application "System Events" to get name of first process whose frontmost is true');
  return { content: [{ type: 'text', text: out }] };
});

server.tool('osascript_direct', { action: z.enum(['openFinder']) }, async (args) => {
  if (args.action !== 'openFinder') {
    return { content: [{ type: 'text', text: 'unsupported action' }] };
  }
  const out = execSync('osascript', ['-e', 'tell application "Finder" to activate'], { encoding: 'utf8' });
  return { content: [{ type: 'text', text: out }] };
});
