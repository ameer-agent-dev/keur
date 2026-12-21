import { sha256Hex } from '../canonical-json.js';
import type { AuditMode, Finding, LoadedWorkflow } from '../types.js';

function extractWebhookClientPrefix(rawPath: string): string | null {
  const normalized = rawPath.trim().replace(/^\/+/, '');
  const segments = normalized.split('/').filter(Boolean);
  if (segments.length < 2) return null;
  const first = segments[0]!.toLowerCase();
  if (/^client[-_a-z0-9]+$/i.test(first) || rawPath.trim().startsWith('/')) {
    return first;
  }
  return null;
}

function extractCredentialClientPrefix(credName: string): string | null {
  const match = /^([a-zA-Z][a-zA-Z0-9-]*client[a-zA-Z0-9-]*|client[a-zA-Z0-9-]*)_/i.exec(credName.trim());
  if (!match) return null;
  return match[1]!.toLowerCase();
}

export function runWorkflowRules(workflows: LoadedWorkflow[], mode: AuditMode): Finding[] {
  const findings: Finding[] = [];
  const clientPrefixes = new Set<string>();
  const clientFiles = new Set<string>();

  for (const wf of workflows) {
    // Rule 8: NO_ERROR_WF
    if (wf.active) {
      const errorWorkflow = wf.settings.errorWorkflow;
      if (typeof errorWorkflow !== 'string' || errorWorkflow.trim() === '') {
        findings.push({
          ruleId: 'NO_ERROR_WF',
          severity: 'HIGH',
          scope: 'workflow',
          targetRef: wf.file,
          file: wf.file,
          evidenceHash: sha256Hex(`NO_ERROR_WF:${wf.file}:${wf.name}`),
          message: `Active workflow "${wf.name}" has no settings.errorWorkflow configured.`,
          remediation:
            'Assign a dedicated error workflow in workflow settings so failed production runs alert an operator.',
        });
      }

      // Rule 12: WORKFLOW_NO_TIMEOUT
      const timeout = wf.settings.executionTimeout;
      if (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout <= 0) {
        findings.push({
          ruleId: 'WORKFLOW_NO_TIMEOUT',
          severity: 'MEDIUM',
          scope: 'workflow',
          targetRef: wf.file,
          file: wf.file,
          evidenceHash: sha256Hex(`WORKFLOW_NO_TIMEOUT:${wf.file}:${String(timeout ?? 'unset')}`),
          message: `Active workflow "${wf.name}" has no positive settings.executionTimeout.`,
          remediation:
            'Set a finite settings.executionTimeout (in seconds) so hung executions cannot pin worker slots indefinitely.',
        });
      }
    }

    for (const node of wf.nodes) {
      // Rule 9: WEBHOOK_NO_AUTH
      if (node.type === 'n8n-nodes-base.webhook') {
        const auth = node.parameters?.authentication;
        if (typeof auth !== 'string' || auth.trim() === '' || auth.trim().toLowerCase() === 'none') {
          findings.push({
            ruleId: 'WEBHOOK_NO_AUTH',
            severity: 'CRITICAL',
            scope: 'workflow',
            targetRef: `${wf.file}#${node.name}`,
            file: wf.file,
            evidenceHash: sha256Hex(`WEBHOOK_NO_AUTH:${wf.file}:${node.name}:${String(auth ?? 'missing')}`),
            message: `Webhook node "${node.name}" in "${wf.name}" has no authentication enabled.`,
            remediation:
              'Enable headerAuth, basicAuth, or jwtAuth on the webhook node before exposing it on a client instance.',
          });
        }

        const rawPath = node.parameters?.path;
        if (typeof rawPath === 'string') {
          const prefix = extractWebhookClientPrefix(rawPath);
          if (prefix) {
            clientPrefixes.add(`path:${prefix}`);
            clientFiles.add(wf.file);
          }
        }
      }

      // Collect credential prefixes for agency multi-client heuristic
      if (node.credentials) {
        for (const credVal of Object.values(node.credentials)) {
          const credName = typeof credVal === 'string' ? credVal : credVal?.name;
          if (typeof credName === 'string') {
            const prefix = extractCredentialClientPrefix(credName);
            if (prefix) {
              clientPrefixes.add(`cred:${prefix}`);
              clientFiles.add(wf.file);
            }
          }
        }
      }
    }
  }

  // Rule 11: SUL_MULTI_CLIENT
  if (mode === 'agency') {
    const pathClients = new Set(
      [...clientPrefixes].filter((p) => p.startsWith('path:')).map((p) => p.slice(5))
    );
    const credClients = new Set(
      [...clientPrefixes].filter((p) => p.startsWith('cred:')).map((p) => p.slice(5))
    );

    if (pathClients.size >= 2 || credClients.size >= 2) {
      const detected = [...new Set([...pathClients, ...credClients])].sort();
      const sortedFiles = [...clientFiles].sort();
      findings.push({
        ruleId: 'SUL_MULTI_CLIENT',
        severity: 'INFO',
        category: 'ADVISORY_HEURISTIC',
        scope: 'workflow',
        targetRef: `agency:${detected.join(',')}`,
        file: sortedFiles[0] ?? 'workflows',
        evidenceHash: sha256Hex(`SUL_MULTI_CLIENT:${detected.join(',')}`),
        message: `Detected ${detected.length} distinct client prefixes (${detected.join(', ')}) on one n8n instance. Review n8n Sustainable Use License (SUL) multi-tenant isolation requirements with legal counsel.`,
        remediation:
          'Verify whether each client requires an isolated n8n deployment or an appropriate commercial license under n8n SUL terms.',
      });
    }
  }

  return findings;
}
