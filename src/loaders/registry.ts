import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { z } from 'zod';
import type { ModelEolRegistry } from '../types.js';
import { InputLoadError } from './workflows.js';

const DateRegex = /^\d{4}-\d{2}-\d{2}$/;

const ModelEolRegistrySchema = z.object({
  lastUpdated: z.string().regex(DateRegex, 'lastUpdated must be YYYY-MM-DD'),
  models: z.array(
    z.object({
      id: z.string().min(1),
      provider: z.string().min(1),
      eolDate: z.string().regex(DateRegex, 'eolDate must be YYYY-MM-DD'),
      replacement: z.string().min(1),
    })
  ),
});

export function defaultRegistryPath(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  // Works from both dist/loaders/registry.js and .test-dist/src/loaders/registry.js
  const distCandidate = path.resolve(currentDir, '..', '..', 'data', 'models-eol.json');
  const testDistCandidate = path.resolve(currentDir, '..', '..', '..', 'data', 'models-eol.json');
  return currentDir.includes('.test-dist') ? testDistCandidate : distCandidate;
}

export async function loadRegistry(registryPath?: string): Promise<ModelEolRegistry> {
  const target = registryPath ?? defaultRegistryPath();
  let rawText: string;
  try {
    rawText = await readFile(target, 'utf8');
  } catch (err) {
    throw new InputLoadError(`Unable to read model registry ${target}: ${(err as Error).message}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new InputLoadError(`Malformed JSON in model registry ${target}: ${(err as Error).message}`);
  }

  const result = ModelEolRegistrySchema.safeParse(parsed);
  if (!result.success) {
    throw new InputLoadError(
      `Invalid model registry schema in ${target}: ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}
