import type { AuditInput, AuditReport, AuditSummary, Finding } from '../types.js';
import { runInfraRules } from './infra-rules.js';
import { runModelEolRules } from './model-eol.js';
import { runSecretRules } from './secret-rules.js';
import { runWorkflowRules } from './workflow-rules.js';

const SEVERITY_ORDER: Record<Finding['severity'], number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  INFO: 3,
};

export function runAudit(input: AuditInput): AuditReport {
  const notices: string[] = [];

  const infraFindings = runInfraRules(input.compose, input.env, input.ramMb);
  const workflowFindings = runWorkflowRules(input.workflows, input.mode);
  const secretFindings = runSecretRules(input.workflows, input.compose, input.env);
  const modelResult = runModelEolRules(input.workflows, input.registry, input.asOfDate);

  notices.push(...modelResult.notices);

  const allFindings: Finding[] = [
    ...infraFindings,
    ...workflowFindings,
    ...secretFindings,
    ...modelResult.findings,
  ];

  // Apply .keurignore entries (valid only when expiresAt > asOfDate)
  const activeIgnores = new Map<string, string>();
  if (input.ignore) {
    for (const entry of input.ignore.entries) {
      if (entry.expiresAt > input.asOfDate) {
        activeIgnores.set(`${entry.ruleId}::${entry.targetRef}`, entry.reason);
      } else {
        notices.push(
          `Ignore entry for ${entry.ruleId} (${entry.targetRef}) expired on ${entry.expiresAt} and was not applied.`
        );
      }
    }
  }

  const processedFindings: Finding[] = allFindings.map((finding) => {
    const key = `${finding.ruleId}::${finding.targetRef}`;
    if (activeIgnores.has(key)) {
      return { ...finding, suppressed: true };
    }
    return finding;
  });

  processedFindings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.targetRef.localeCompare(b.targetRef);
  });

  const summary: AuditSummary = {
    critical: 0,
    high: 0,
    medium: 0,
    info: 0,
    suppressed: 0,
  };

  for (const finding of processedFindings) {
    if (finding.suppressed) {
      summary.suppressed += 1;
      continue;
    }
    if (finding.severity === 'CRITICAL') summary.critical += 1;
    else if (finding.severity === 'HIGH') summary.high += 1;
    else if (finding.severity === 'MEDIUM') summary.medium += 1;
    else summary.info += 1;
  }

  return {
    tool: 'keur',
    version: input.version,
    generatedAtUtc: input.generatedAtUtc ?? new Date().toISOString(),
    mode: input.mode,
    summary,
    notices,
    findings: processedFindings,
  };
}

export function hasFailingFindings(report: AuditReport): boolean {
  return report.summary.critical > 0 || report.summary.high > 0;
}
