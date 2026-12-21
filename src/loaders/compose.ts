import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import type { ComposeService, LoadedCompose } from '../types.js';
import { InputLoadError } from './workflows.js';

function normalizeEnvironment(env: unknown): Record<string, string> {
  const result: Record<string, string> = {};
  if (Array.isArray(env)) {
    for (const item of env) {
      if (typeof item !== 'string') continue;
      const eqIdx = item.indexOf('=');
      if (eqIdx === -1) {
        result[item.trim()] = '';
      } else {
        const key = item.slice(0, eqIdx).trim();
        const val = item.slice(eqIdx + 1);
        if (key) result[key] = val;
      }
    }
  } else if (env && typeof env === 'object') {
    for (const [key, val] of Object.entries(env as Record<string, unknown>)) {
      if (val === null || val === undefined) {
        result[key] = '';
      } else {
        result[key] = String(val);
      }
    }
  }
  return result;
}

function normalizeCommand(cmd: unknown): string[] {
  if (Array.isArray(cmd)) {
    return cmd.map((part) => String(part));
  }
  if (typeof cmd === 'string') {
    return cmd.trim().split(/\s+/).filter(Boolean);
  }
  return [];
}

function normalizeVolumes(volumes: unknown): string[] {
  if (!Array.isArray(volumes)) return [];
  const out: string[] = [];
  for (const vol of volumes) {
    if (typeof vol === 'string') {
      out.push(vol);
    } else if (vol && typeof vol === 'object') {
      const target = (vol as Record<string, unknown>).target;
      const source = (vol as Record<string, unknown>).source;
      if (typeof target === 'string') {
        out.push(typeof source === 'string' ? `${source}:${target}` : target);
      }
    }
  }
  return out;
}

export async function loadCompose(composePath: string): Promise<LoadedCompose> {
  let rawText: string;
  try {
    rawText = await readFile(composePath, 'utf8');
  } catch (err) {
    throw new InputLoadError(`Unable to read compose file ${composePath}: ${(err as Error).message}`);
  }

  let doc: unknown;
  try {
    doc = parseYaml(rawText);
  } catch (err) {
    throw new InputLoadError(`Malformed YAML in compose file ${composePath}: ${(err as Error).message}`);
  }

  if (!doc || typeof doc !== 'object' || !('services' in doc)) {
    throw new InputLoadError(`Compose file ${composePath} must contain a top-level "services" mapping`);
  }

  const rawServices = (doc as Record<string, unknown>).services;
  if (!rawServices || typeof rawServices !== 'object' || Array.isArray(rawServices)) {
    throw new InputLoadError(`Compose file ${composePath} "services" must be a mapping`);
  }

  const services: ComposeService[] = [];
  for (const [name, svcRaw] of Object.entries(rawServices as Record<string, unknown>)) {
    const svcObj = svcRaw && typeof svcRaw === 'object' ? (svcRaw as Record<string, unknown>) : {};
    services.push({
      name,
      image: typeof svcObj.image === 'string' ? svcObj.image : undefined,
      environment: normalizeEnvironment(svcObj.environment),
      command: normalizeCommand(svcObj.command),
      volumes: normalizeVolumes(svcObj.volumes),
    });
  }

  return { file: composePath, services };
}
