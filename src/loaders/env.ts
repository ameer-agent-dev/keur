import { readFile } from 'node:fs/promises';
import type { LoadedEnv } from '../types.js';
import { InputLoadError } from './workflows.js';

export function parseEnvText(text: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cleaned = line.startsWith('export ') ? line.slice('export '.length).trim() : line;
    const eqIdx = cleaned.indexOf('=');
    if (eqIdx === -1) continue;
    const key = cleaned.slice(0, eqIdx).trim();
    let val = cleaned.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    if (key) {
      values[key] = val;
    }
  }
  return values;
}

export async function loadEnvFile(envPath: string): Promise<LoadedEnv> {
  let rawText: string;
  try {
    rawText = await readFile(envPath, 'utf8');
  } catch (err) {
    throw new InputLoadError(`Unable to read env file ${envPath}: ${(err as Error).message}`);
  }
  return {
    file: envPath,
    values: parseEnvText(rawText),
  };
}
