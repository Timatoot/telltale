import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const BASE = '/srv/app/data';
const readTextFile = readFile;
const writeTextFile = writeFile;

export async function readStoredFile(args: { file: string }): Promise<string> {
  const target = path.join(BASE, args.file);
  return readTextFile(target, 'utf-8');
}

export async function writeStoredFile(args: { file: string; content: string }): Promise<void> {
  const target = path.join(BASE, args.file);
  await writeTextFile(target, args.content, 'utf-8');
}
