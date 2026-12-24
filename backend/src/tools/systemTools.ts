import { exec as execCb } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { config } from '../config.js';

const execAsync = promisify(execCb);

function resolveSafePath(relPath: string, sandboxRoot = config.sandboxRoot): string {
  const root = path.resolve(sandboxRoot);
  const candidate = path.isAbsolute(relPath) ? path.resolve(relPath) : path.resolve(root, relPath);
  const rel = path.relative(root, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Sandbox boundary violation: '${relPath}' escapes ${root}`);
  }
  return candidate;
}

export async function fsListFiles(args: { path?: string }, sandboxRoot = config.sandboxRoot): Promise<Record<string, unknown>> {
  const relPath = args.path ?? '.';
  const target = resolveSafePath(relPath, sandboxRoot);
  const dirents = await fs.readdir(target, { withFileTypes: true });
  const entries = await Promise.all(
    dirents
      .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name))
      .map(async (d) => {
        const full = path.join(target, d.name);
        const st = d.isFile() ? await fs.stat(full) : null;
        return {
          name: d.name,
          type: d.isDirectory() ? 'dir' : 'file',
          size_bytes: st ? st.size : 0,
        };
      }),
  );
  return { path: relPath, entries };
}

export async function fsReadFile(args: { path: string }, sandboxRoot = config.sandboxRoot): Promise<Record<string, unknown>> {
  const target = resolveSafePath(args.path, sandboxRoot);
  const content = await fs.readFile(target, 'utf-8');
  return {
    path: args.path,
    size_bytes: Buffer.byteLength(content, 'utf-8'),
    content: content.slice(0, 12000),
  };
}

export async function fsWriteFile(
  args: { path: string; content: string },
  sandboxRoot = config.sandboxRoot,
): Promise<Record<string, unknown>> {
  const target = resolveSafePath(args.path, sandboxRoot);
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, args.content, 'utf-8');
  return {
    path: args.path,
    bytes_written: Buffer.byteLength(args.content, 'utf-8'),
    status: 'written',
  };
}

export async function fsDeleteFile(args: { path: string }, sandboxRoot = config.sandboxRoot): Promise<Record<string, unknown>> {
  const target = resolveSafePath(args.path, sandboxRoot);
  await fs.unlink(target);
  return { path: args.path, status: 'deleted' };
}

export async function sysRunCommand(
  args: { command: string },
  sandboxRoot = config.sandboxRoot,
): Promise<Record<string, unknown>> {
  const root = path.resolve(sandboxRoot);
  try {
    const { stdout, stderr } = await execAsync(args.command, { cwd: root, timeout: 10_000 });
    return {
      command: args.command,
      exit_code: 0,
      stdout: stdout.slice(0, 4000),
      stderr: stderr.slice(0, 2000),
    };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      command: args.command,
      exit_code: typeof e.code === 'number' ? e.code : 1,
      stdout: (e.stdout ?? '').slice(0, 4000),
      stderr: (e.stderr ?? e.message ?? '').slice(0, 2000),
    };
  }
}
