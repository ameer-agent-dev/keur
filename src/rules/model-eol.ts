import { sha256Hex } from '../canonical-json.js';
import type { Finding, LoadedWorkflow, ModelEolRegistry } from '../types.js';

const MODEL_KEYS = new Set(['model', 'modelId', 'modelName']);
const MS_PER_DAY = 86_400_000;

function parseUtcDateMs(isoDate: string): number {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (!match) {
    throw new Error(`Invalid YYYY-MM-DD date: ${isoDate}`);
  }
  return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
}

function extractModelIds(value: unknown, found: Set<string>): void {
  if (!value || typeof value !== 'object') return;

  if (Array.isArray(value)) {
    for (const item of value) {
      extractModelIds(item, found);
    }
    return;
  }

  const record = value as Record<string, unknown>;
  for (const [key, prop] of Object.entries(record)) {
    if (MODEL_KEYS.has(key)) {
      if (typeof prop === 'string' && prop.trim() !== '') {
        found.add(prop.trim());
      } else if (prop && typeof prop === 'object' && !Array.isArray(prop)) {
        const rl = prop as Record<string, unknown>;
        if (typeof rl.value === 'string' && rl.value.trim() !== '') {
          found.add(rl.value.trim());
        }
      }
    }
    if (prop && typeof prop === 'object') {
      extractModelIds(prop, found);
    }
  }
}

export function runModelEolRules(
  workflows: LoadedWorkflow[],
  registry: ModelEolRegistry,
  asOfDate: string
): { findings: Finding[]; notices: string[] } {
  const findings: Finding[] = [];
  const notices: string[] = [];

  const asOfMs = parseUtcDateMs(asOfDate);
  const lastUpdatedMs = parseUtcDateMs(registry.lastUpdated);
  const ageDays = Math.floor((asOfMs - lastUpdatedMs) / MS_PER_DAY);
  if (ageDays > 30) {
    notices.push(
      `Model EOL registry (models-eol.json) is stale: lastUpdated=${registry.lastUpdated} is ${ageDays} days older than asOfDate=${asOfDate}.`
    );
  }

  const modelMap = new Map(registry.models.map((m) => [m.id, m]));

  for (const wf of workflows) {
    for (const node of wf.nodes) {
      const modelIds = new Set<string>();
      extractModelIds(node.parameters ?? {}, modelIds);

      for (const modelId of [...modelIds].sort()) {
        const entry = modelMap.get(modelId);
        if (!entry) continue;

        const eolMs = parseUtcDateMs(entry.eolDate);
        const daysUntilEol = Math.floor((eolMs - asOfMs) / MS_PER_DAY);

        if (daysUntilEol <= 0) {
          findings.push({
            ruleId: 'MODEL_EOL',
            severity: 'HIGH',
            scope: 'model',
            targetRef: `${wf.file}#${node.name}:${modelId}`,
            file: wf.file,
            evidenceHash: sha256Hex(`MODEL_EOL:${wf.file}:${node.name}:${modelId}:${entry.eolDate}`),
            message: `Node "${node.name}" references retired model "${modelId}" (EOL ${entry.eolDate}, replacement: "${entry.replacement}").`,
            remediation: `Update node "${node.name}" from "${modelId}" to "${entry.replacement}" and re-verify workflow outputs.`,
          });
        } else if (daysUntilEol <= 30) {
          findings.push({
            ruleId: 'MODEL_EOL',
            severity: 'MEDIUM',
            scope: 'model',
            targetRef: `${wf.file}#${node.name}:${modelId}`,
            file: wf.file,
            evidenceHash: sha256Hex(`MODEL_EOL:${wf.file}:${node.name}:${modelId}:${entry.eolDate}`),
            message: `Node "${node.name}" references model "${modelId}" retiring in ${daysUntilEol} days (${entry.eolDate}; replacement: "${entry.replacement}").`,
            remediation: `Plan migration of node "${node.name}" from "${modelId}" to "${entry.replacement}" before ${entry.eolDate}.`,
          });
        }
      }
    }
  }

  return { findings, notices };
}
