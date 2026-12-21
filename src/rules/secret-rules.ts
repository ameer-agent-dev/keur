import { sha256Hex } from '../canonical-json.js';
import type { Finding, LoadedCompose, LoadedEnv, LoadedWorkflow } from '../types.js';

interface SecretPattern {
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { label: 'API key (sk-)', regex: /sk-[A-Za-z0-9_-]{16,}/g },
  { label: 'GitHub PAT (ghp_)', regex: /ghp_[A-Za-z0-9]{20,}/g },
  { label: 'Slack token (xox*)', regex: /xox[baprs]-[A-Za-z0-9-]{16,}/g },
  { label: 'AWS access key (AKIA)', regex: /AKIA[0-9A-Z]{16}/g },
  { label: 'Bearer token', regex: /Bearer [A-Za-z0-9._-]{20,}/g },
];

function findSecretMatches(text: string): Array<{ label: string; value: string }> {
  const matches: Array<{ label: string; value: string }> = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pattern.regex.exec(text)) !== null) {
      matches.push({ label: pattern.label, value: m[0] });
    }
  }
  return matches;
}

function scanValueStrings(
  value: unknown,
  onString: (str: string, keyPath: string) => void,
  currentPath = ''
): void {
  if (typeof value === 'string') {
    onString(value, currentPath);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanValueStrings(value[i], onString, `${currentPath}[${i}]`);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nextPath = currentPath ? `${currentPath}.${k}` : k;
      scanValueStrings(v, onString, nextPath);
    }
  }
}

export function runSecretRules(
  workflows: LoadedWorkflow[],
  compose?: LoadedCompose,
  env?: LoadedEnv
): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  const recordFinding = (file: string, targetRef: string, label: string, matchedSecret: string): void => {
    const evidenceHash = sha256Hex(matchedSecret);
    const dedupKey = `${targetRef}:${evidenceHash}`;
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);

    findings.push({
      ruleId: 'HARDCODED_SECRET',
      severity: 'CRITICAL',
      scope: 'credential',
      targetRef,
      file,
      evidenceHash,
      message: `Detected hardcoded ${label} in ${targetRef} (value redacted; sha256=${evidenceHash.slice(0, 12)}...).`,
      remediation:
        'Remove the literal credential from workflow or config files, rotate the exposed secret, and reference an n8n credential or secret manager instead.',
    });
  };

  for (const wf of workflows) {
    for (const node of wf.nodes) {
      scanValueStrings(node.parameters ?? {}, (str) => {
        for (const match of findSecretMatches(str)) {
          recordFinding(wf.file, `${wf.file}#${node.name}`, match.label, match.value);
        }
      });
    }

    // Also scan any top-level fields outside nodes (e.g. pinData or staticData)
    const nonNodeRaw: Record<string, unknown> = { ...wf.raw };
    delete nonNodeRaw.nodes;
    scanValueStrings(nonNodeRaw, (str, keyPath) => {
      for (const match of findSecretMatches(str)) {
        recordFinding(wf.file, `${wf.file}#${keyPath || 'root'}`, match.label, match.value);
      }
    });
  }

  if (env) {
    for (const [key, val] of Object.entries(env.values)) {
      for (const match of findSecretMatches(val)) {
        recordFinding(env.file, `${env.file}#${key}`, match.label, match.value);
      }
    }
  }

  if (compose) {
    for (const svc of compose.services) {
      for (const [key, val] of Object.entries(svc.environment)) {
        for (const match of findSecretMatches(val)) {
          recordFinding(compose.file, `${compose.file}#services.${svc.name}.${key}`, match.label, match.value);
        }
      }
    }
  }

  return findings;
}
