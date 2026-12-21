import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import type { KeurIgnoreFile } from '../types.js';
import { InputLoadError } from './workflows.js';

const DateRegex = /^\d{4}-\d{2}-\d{2}$/;

const KeurIgnoreSchema = z.object({
  entries: z.array(
    z.object({
      ruleId: z.string().min(1),
      targetRef: z.string().min(1),
      reason: z.string().min(1),
      expiresAt: z.string().regex(DateRegex, 'expiresAt must be YYYY-MM-DD'),
    })
  ),
});

export async function loadIgnoreFile(ignorePath: string): Promise<KeurIgnoreFile> {
  let rawText: string;
  try {
    rawText = await readFile(ignorePath, 'utf8');
  } catch (err) {
    throw new InputLoadError(`Unable to read ignore file ${ignorePath}: ${(err as Error).message}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new InputLoadError(`Malformed JSON in ignore file ${ignorePath}: ${(err as Error).message}`);
  }

  const result = KeurIgnoreSchema.safeParse(parsed);
  if (!result.success) {
    throw new InputLoadError(
      `Invalid .keurignore schema in ${ignorePath}: ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}
