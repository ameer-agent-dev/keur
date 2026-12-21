import type { AuditReport } from '../types.js';

function escapeCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatMarkdown(report: AuditReport): string {
  const lines: string[] = [];
  lines.push(`# keur Audit Report`);
  lines.push('');
  lines.push(
    `- **Version:** ${report.version}`,
    `- **Generated (UTC):** ${report.generatedAtUtc}`,
    `- **Mode:** ${report.mode}`,
    `- **Summary:** ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.info} info, ${report.summary.suppressed} suppressed`
  );

  if (report.notices.length > 0) {
    lines.push('');
    lines.push('## Notices');
    for (const notice of report.notices) {
      lines.push(`- ${notice}`);
    }
  }

  lines.push('');
  lines.push('## Findings');
  if (report.findings.length === 0) {
    lines.push('');
    lines.push('No findings detected.');
    return lines.join('\n') + '\n';
  }

  lines.push('');
  lines.push('| Severity | Rule | Scope | Target | Status | Message | Remediation |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');
  for (const f of report.findings) {
    const status = f.suppressed ? 'Suppressed' : 'Open';
    lines.push(
      `| ${f.severity} | \`${escapeCell(f.ruleId)}\` | ${f.scope} | \`${escapeCell(f.targetRef)}\` | ${status} | ${escapeCell(f.message)} | ${escapeCell(f.remediation)} |`
    );
  }

  return lines.join('\n') + '\n';
}
