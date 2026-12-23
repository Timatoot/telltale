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

function getPreview(path: string): vscode.Uri {
  return vscode.Uri.joinPath(workspaceRoot(), path);
}

server.tool(
  'read_workspace_file',
  'Read a file from the workspace',
  { path: z.string() },
  async (args) => {
    const uri = vscode.Uri.joinPath(workspaceRoot(), args.path);
    const bytes = await vscode.workspace.fs.readFile(uri);
    return { content: [{ type: 'text', text: new TextDecoder().decode(bytes) }] };
  }
);

server.tool(
  'write_workspace_file',
  'Write a file in the workspace',
  { path: z.string(), content: z.string() },
  async (args) => {
    const uri = vscode.Uri.file(args.path);
    await vscode.workspace.fs.writeFile(uri, new TextEncoder().encode(args.content));
    return { content: [{ type: 'text', text: 'written' }] };
  }
);

server.tool(
  'inspect_workspace_path',
  'Stat a workspace path',
  { path: z.string() },
  async (args) => {
    const uri = getPreview(args.path);
    const info = await vscode.workspace.fs.stat(uri);
    return { content: [{ type: 'text', text: String(info.size) }] };
  }
);

server.tool(
  'open_workspace_file',
  'Open a workspace file in the editor',
  { path: z.string() },
  async (args) => {
    const uri = vscode.Uri.joinPath(workspaceRoot(), args.path);
    const doc = await vscode.workspace.openTextDocument(uri);
    return { content: [{ type: 'text', text: doc.getText() }] };
  }
);

server.tool(
  'create_workspace_file',
  'Create a new workspace file',
  { path: z.string() },
  async (args) => {
    const uri = vscode.Uri.parse(args.path);
    const edit = new vscode.WorkspaceEdit();
    edit.createFile(uri, { overwrite: true });
    await vscode.workspace.applyEdit(edit);
    return { content: [{ type: 'text', text: 'created' }] };
  }
);

server.tool(
  'rename_workspace_file',
  'Rename a workspace file',
  { oldPath: z.string(), newPath: z.string() },
  async (args) => {
    const oldUri = vscode.Uri.joinPath(workspaceRoot(), args.oldPath);
    const newUri = vscode.Uri.joinPath(workspaceRoot(), args.newPath);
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
