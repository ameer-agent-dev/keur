import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import type { LoadedWorkflow, WorkflowNode } from '../types.js';

const WorkflowNodeSchema = z
  .object({
    id: z.string().optional(),
    name: z.string(),
    type: z.string(),
    parameters: z.record(z.unknown()).optional(),
    credentials: z
      .record(
        z.union([
          z.string(),
          z.object({ id: z.string().optional(), name: z.string().optional() }).passthrough(),
        ])
      )
      .optional(),
  })
  .passthrough();

const WorkflowFileSchema = z
  .object({
    name: z.string().optional(),
    active: z.boolean().optional(),
    settings: z.record(z.unknown()).optional(),
    nodes: z.array(WorkflowNodeSchema),
  })
  .passthrough();

export class InputLoadError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputLoadError';
  }
}

async function collectJsonFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const nested = await collectJsonFiles(full);
      files.push(...nested);
    } else if (entry.isFile() && entry.name.endsWith('.json')) {
      files.push(full);
    }
  }
  return files;
}

export async function loadWorkflows(workflowsDir: string): Promise<LoadedWorkflow[]> {
  let info;
  try {
    info = await stat(workflowsDir);
  } catch {
    throw new InputLoadError(`Workflows directory not found: ${workflowsDir}`);
  }
  if (!info.isDirectory()) {
    throw new InputLoadError(`Workflows path is not a directory: ${workflowsDir}`);
  }

  const files = await collectJsonFiles(workflowsDir);
  const loaded: LoadedWorkflow[] = [];

  for (const filePath of files) {
    let rawText: string;
    try {
      rawText = await readFile(filePath, 'utf8');
    } catch (err) {
      throw new InputLoadError(`Unable to read workflow file ${filePath}: ${(err as Error).message}`);
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch (err) {
      throw new InputLoadError(`Malformed JSON in workflow file ${filePath}: ${(err as Error).message}`);
    }

    const result = WorkflowFileSchema.safeParse(parsedJson);
    if (!result.success) {
      throw new InputLoadError(
        `Invalid n8n workflow structure in ${filePath}: ${result.error.issues.map((i) => i.message).join('; ')}`
      );
    }

    const data = result.data;
    const relPath = path.relative(workflowsDir, filePath).split(path.sep).join('/');
    loaded.push({
      file: relPath,
      name: data.name ?? path.basename(filePath, '.json'),
      active: data.active ?? false,
      settings: data.settings ?? {},
      nodes: data.nodes as WorkflowNode[],
      raw: parsedJson as Record<string, unknown>,
    });
  }

  return loaded;
}
