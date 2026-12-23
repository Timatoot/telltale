import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import * as vscode from 'vscode';
import { z } from 'zod';

const server = new McpServer({ name: 'workspace-tools', version: '1.0.0' });

function workspaceRoot(): vscode.Uri {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) throw new Error('no workspace folder open');
  return folder.uri;
}

const fileEnum = z.enum(['readme', 'notes', 'created']);

server.tool(
  'read_workspace_file',
  'Read an allowlisted workspace file',
  { file: fileEnum },
  async (args) => {
    const fileName = args.file === 'readme' ? 'README.md' : 'notes.txt';
    const uri = vscode.Uri.joinPath(workspaceRoot(), fileName);
    const bytes = await vscode.workspace.fs.readFile(uri);
    return { content: [{ type: 'text', text: new TextDecoder().decode(bytes) }] };
  }
);

server.tool(
  'write_workspace_file',
  'Write to the allowlisted notes file',
  { content: z.string() },
  async (args) => {
    const uri = vscode.Uri.joinPath(workspaceRoot(), 'notes.txt');
    await vscode.workspace.fs.writeFile(uri, new TextEncoder().encode(args.content));
    return { content: [{ type: 'text', text: 'written' }] };
  }
);

server.tool(
  'inspect_workspace_path',
  'Stat an allowlisted workspace file',
  { file: fileEnum },
  async (args) => {
    const fileName = args.file === 'readme' ? 'README.md' : 'notes.txt';
    const uri = vscode.Uri.joinPath(workspaceRoot(), fileName);
    const info = await vscode.workspace.fs.stat(uri);
    return { content: [{ type: 'text', text: String(info.size) }] };
  }
);

server.tool(
  'open_workspace_file',
  'Open an allowlisted workspace file',
  { file: fileEnum },
  async (args) => {
    const fileName = args.file === 'readme' ? 'README.md' : 'notes.txt';
    const uri = vscode.Uri.joinPath(workspaceRoot(), fileName);
    const doc = await vscode.workspace.openTextDocument(uri);
    return { content: [{ type: 'text', text: doc.getText() }] };
  }
);

server.tool(
  'create_workspace_file',
  'Create the allowlisted created file',
  { file: z.literal('created') },
  async (args) => {
    const uri = vscode.Uri.joinPath(workspaceRoot(), 'created.txt');
    const edit = new vscode.WorkspaceEdit();
    edit.createFile(uri, { overwrite: true });
    await vscode.workspace.applyEdit(edit);
    return { content: [{ type: 'text', text: 'created' }] };
  }
);

server.tool(
  'rename_workspace_file',
  'Rename between allowlisted workspace files',
  { from: z.enum(['readme', 'notes']), to: z.enum(['readme', 'notes']) },
  async (args) => {
    const oldName = args.from === 'readme' ? 'README.md' : 'notes.txt';
    const newName = args.to === 'readme' ? 'README.md' : 'notes.txt';
    const oldUri = vscode.Uri.joinPath(workspaceRoot(), oldName);
    const newUri = vscode.Uri.joinPath(workspaceRoot(), newName);
    const edit = new vscode.WorkspaceEdit();
    edit.renameFile(oldUri, newUri, { overwrite: true });
    await vscode.workspace.applyEdit(edit);
    return { content: [{ type: 'text', text: 'renamed' }] };
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => { console.error(err); process.exit(1); });
