import { sha256Hex } from '../canonical-json.js';
import type { ComposeService, Finding, LoadedCompose, LoadedEnv } from '../types.js';

const PLACEHOLDER_KEYS = new Set([
  'changeme',
  'secret',
  'test',
  'n8n-encryption-key',
  'your-encryption-key',
  'placeholder',
]);

function isN8nService(svc: ComposeService): boolean {
  const name = svc.name.toLowerCase();
  const image = (svc.image ?? '').toLowerCase();
  return name.includes('n8n') || image.includes('n8n');
}

function isRedisService(svc: ComposeService): boolean {
  const name = svc.name.toLowerCase();
  const image = (svc.image ?? '').toLowerCase();
  return name.includes('redis') || image.includes('redis');
}

function resolveEnvValue(raw: string | undefined, envMap: Record<string, string>): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  const varMatch = /^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$/.exec(trimmed);
  if (varMatch) {
    const varName = varMatch[1]!;
    const fallback = varMatch[2];
    const resolved = envMap[varName];
    if (resolved !== undefined && resolved !== '') {
      return resolved;
    }
    return fallback;
  }
  return trimmed;
}

function mergeEffectiveEnv(
  compose?: LoadedCompose,
  env?: LoadedEnv
): { merged: Record<string, string>; hasComposeKeyRef: boolean; sourceFile: string } {
  const envValues = env?.values ?? {};
  const merged: Record<string, string> = { ...envValues };
  let hasComposeKeyRef = false;

  if (compose) {
    const n8nServices = compose.services.filter(isN8nService);
    const targetServices = n8nServices.length > 0 ? n8nServices : compose.services;
    for (const svc of targetServices) {
      if ('N8N_ENCRYPTION_KEY' in svc.environment) {
        hasComposeKeyRef = true;
      }
      for (const [k, rawVal] of Object.entries(svc.environment)) {
        const resolved = resolveEnvValue(rawVal, envValues);
        if (resolved !== undefined) {
          merged[k] = resolved;
        }
      }
    }
  }

  return {
    merged,
    hasComposeKeyRef,
    sourceFile: compose?.file ?? env?.file ?? 'host-config',
  };
}

function isValidEncryptionKey(value: string | undefined): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  if (trimmed.length < 16) return false;
  if (PLACEHOLDER_KEYS.has(trimmed.toLowerCase())) return false;
  return true;
}

function hasNoEvictionPolicy(command: string[]): boolean {
  for (let i = 0; i < command.length; i++) {
    const token = command[i]!;
    if (token === '--maxmemory-policy' && command[i + 1]?.toLowerCase() === 'noeviction') {
      return true;
    }
    if (token.toLowerCase() === '--maxmemory-policy=noeviction') {
      return true;
    }
  }
  return false;
}

function mountsN8nDataDir(svc: ComposeService): boolean {
  return svc.volumes.some((vol) => {
    const parts = vol.split(':');
    const containerPath = parts.length >= 2 ? parts[1] : parts[0];
    return containerPath?.trim() === '/home/node/.n8n';
  });
}

export function runInfraRules(
  compose?: LoadedCompose,
  env?: LoadedEnv,
  ramMb?: number
): Finding[] {
  if (!compose && !env) {
    return [];
  }

  const findings: Finding[] = [];
  const { merged, hasComposeKeyRef, sourceFile } = mergeEffectiveEnv(compose, env);
  const executionsMode = (merged.EXECUTIONS_MODE ?? '').toLowerCase();
  const isQueueMode = executionsMode === 'queue';

  // Rule 1: INFRA_QUEUE_OOM
  if (isQueueMode) {
    const concRaw = merged.N8N_CONCURRENCY_PRODUCTION_LIMIT;
    const concNum = concRaw !== undefined && concRaw !== '' ? Number(concRaw) : NaN;
    const reasons: string[] = [];

    if (ramMb !== undefined && ramMb < 8192) {
      reasons.push(`host RAM ${ramMb} MB is below the 8192 MB minimum for queue mode`);
    }
    if (!Number.isFinite(concNum) || concNum <= 0) {
      reasons.push('N8N_CONCURRENCY_PRODUCTION_LIMIT is unset or invalid');
    } else if (ramMb !== undefined && concNum * 256 > ramMb) {
      reasons.push(
        `concurrency budget (${concNum} * 256 MB = ${concNum * 256} MB) exceeds host RAM (${ramMb} MB)`
      );
    }

    if (reasons.length > 0) {
      findings.push({
        ruleId: 'INFRA_QUEUE_OOM',
        severity: 'CRITICAL',
        scope: 'host',
        targetRef: `${sourceFile}#EXECUTIONS_MODE`,
        file: sourceFile,
        evidenceHash: sha256Hex(`INFRA_QUEUE_OOM:${reasons.join('|')}`),
        message: `Queue mode OOM risk: ${reasons.join('; ')}.`,
        remediation:
          'Provision at least 8192 MB RAM for queue deployments and set N8N_CONCURRENCY_PRODUCTION_LIMIT so concurrency * 256 MB fits comfortably within available RAM.',
      });
    }
  }

  // Rule 2: INFRA_REDIS_EVICTION
  if (isQueueMode && compose) {
    for (const svc of compose.services.filter(isRedisService)) {
      if (!hasNoEvictionPolicy(svc.command)) {
        findings.push({
          ruleId: 'INFRA_REDIS_EVICTION',
          severity: 'CRITICAL',
          scope: 'host',
          targetRef: `${compose.file}#services.${svc.name}`,
          file: compose.file,
          evidenceHash: sha256Hex(`INFRA_REDIS_EVICTION:${svc.name}:${svc.command.join(' ')}`),
          message: `Redis service "${svc.name}" in queue mode does not enforce "--maxmemory-policy noeviction".`,
          remediation:
            'Configure Redis command with "--maxmemory-policy noeviction" so BullMQ queue keys are never silently evicted under memory pressure.',
        });
      }
    }
  }

  // Rule 3: INFRA_SQLITE_QUEUE
  if (isQueueMode) {
    const dbType = (merged.DB_TYPE ?? '').toLowerCase();
    if (!dbType || dbType === 'sqlite') {
      findings.push({
        ruleId: 'INFRA_SQLITE_QUEUE',
        severity: 'CRITICAL',
        scope: 'host',
        targetRef: `${sourceFile}#DB_TYPE`,
        file: sourceFile,
        evidenceHash: sha256Hex(`INFRA_SQLITE_QUEUE:${dbType || 'unset'}`),
        message: `EXECUTIONS_MODE=queue is paired with unsupported DB_TYPE (${dbType || 'unset, defaults to sqlite'}).`,
        remediation: 'Switch DB_TYPE to postgresdb when running n8n in queue mode.',
      });
    }
  }

  // Rule 4: KEY_BACKUP_SPLIT
  const encryptionKey = merged.N8N_ENCRYPTION_KEY;
  const keyValid = isValidEncryptionKey(encryptionKey);
  const keyBackupVerified = (merged.KEUR_KEY_BACKUP_VERIFIED ?? '').toLowerCase() === 'true';
  const hasSeparateKeyEnvRef = (hasComposeKeyRef || Boolean(env?.values.N8N_ENCRYPTION_KEY)) && keyValid;

  const mountedN8nServices = compose
    ? compose.services.filter((svc) => isN8nService(svc) && mountsN8nDataDir(svc))
    : [];

  if (!keyValid) {
    findings.push({
      ruleId: 'KEY_BACKUP_SPLIT',
      severity: 'HIGH',
      scope: 'credential',
      targetRef: `${sourceFile}#N8N_ENCRYPTION_KEY`,
      file: sourceFile,
      evidenceHash: sha256Hex(`KEY_BACKUP_SPLIT:invalid-key:${encryptionKey ? encryptionKey.length : 0}`),
      message:
        'N8N_ENCRYPTION_KEY is missing, shorter than 16 characters, or uses a placeholder value.',
      remediation:
        'Generate a strong random N8N_ENCRYPTION_KEY (>= 16 chars), store it outside the n8n data volume, and back it up separately.',
    });
  } else if (mountedN8nServices.length > 0 && !keyBackupVerified && !hasSeparateKeyEnvRef) {
    findings.push({
      ruleId: 'KEY_BACKUP_SPLIT',
      severity: 'HIGH',
      scope: 'credential',
      targetRef: `${compose!.file}#services.${mountedN8nServices[0]!.name}.volumes`,
      file: compose!.file,
      evidenceHash: sha256Hex(`KEY_BACKUP_SPLIT:unverified-mount:${mountedN8nServices[0]!.name}`),
      message:
        'Compose mounts /home/node/.n8n without KEUR_KEY_BACKUP_VERIFIED=true or a separate N8N_ENCRYPTION_KEY reference.',
      remediation:
        'Inject N8N_ENCRYPTION_KEY via a separate secret manager or env reference and confirm backup separation with KEUR_KEY_BACKUP_VERIFIED=true.',
    });
  }

  // Rule 5: INFRA_PRUNE_DISABLED
  const pruneVal = merged.EXECUTIONS_DATA_PRUNE?.toLowerCase();
  const maxAgeVal = merged.EXECUTIONS_DATA_MAX_AGE;
  if (pruneVal === 'false' || (!pruneVal && !maxAgeVal)) {
    findings.push({
      ruleId: 'INFRA_PRUNE_DISABLED',
      severity: 'HIGH',
      scope: 'host',
      targetRef: `${sourceFile}#EXECUTIONS_DATA_PRUNE`,
      file: sourceFile,
      evidenceHash: sha256Hex(`INFRA_PRUNE_DISABLED:${pruneVal ?? 'unset'}:${maxAgeVal ?? 'unset'}`),
      message:
        'Execution history pruning is disabled or unconfigured (EXECUTIONS_DATA_PRUNE / EXECUTIONS_DATA_MAX_AGE).',
      remediation:
        'Set EXECUTIONS_DATA_PRUNE=true and EXECUTIONS_DATA_MAX_AGE (for example, 168 hours) to prevent unbounded database growth.',
    });
  }

  // Rule 6: INFRA_BINARY_MEMORY
  const binaryMode = (merged.N8N_DEFAULT_BINARY_DATA_MODE ?? '').toLowerCase();
  if (!binaryMode || binaryMode === 'default') {
    findings.push({
      ruleId: 'INFRA_BINARY_MEMORY',
      severity: 'MEDIUM',
      scope: 'host',
      targetRef: `${sourceFile}#N8N_DEFAULT_BINARY_DATA_MODE`,
      file: sourceFile,
      evidenceHash: sha256Hex(`INFRA_BINARY_MEMORY:${binaryMode || 'unset'}`),
      message: `Binary data mode is "${binaryMode || 'unset (default in-memory)'}" instead of filesystem or s3.`,
      remediation:
        'Set N8N_DEFAULT_BINARY_DATA_MODE=filesystem or s3 to prevent large payloads from exhausting worker memory.',
    });
  }

  return findings;
}
