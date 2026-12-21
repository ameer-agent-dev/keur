import type { AuditReport } from '../types.js';

function pad(str: string, width: number): string {
  return str.length >= width ? str : str + ' '.repeat(width - str.length);
}

export function formatTable(report: AuditReport): string {
  const lines: string[] = [];
  lines.push(
    `keur ${report.version} | mode=${report.mode} | critical=${report.summary.critical} high=${report.summary.high} medium=${report.summary.medium} info=${report.summary.info} suppressed=${report.summary.suppressed}`
  );

  if (report.notices.length > 0) {
    lines.push('');
    lines.push('Notices:');
    for (const notice of report.notices) {
      lines.push(`  - ${notice}`);
    }
  }

  if (report.findings.length === 0) {
    lines.push('');
    lines.push('No findings.');
    return lines.join('\n') + '\n';
  }

  lines.push('');
  const header = [
    pad('SEVERITY', 10),
    pad('RULE', 24),
    pad('TARGET', 34),
    'MESSAGE',
  ].join('  ');
  lines.push(header);
  lines.push('-'.repeat(header.length + 24));

  for (const f of report.findings) {
    const sev = f.suppressed ? `${f.severity}*` : f.severity;
    lines.push(
      [pad(sev, 10), pad(f.ruleId, 24), pad(f.targetRef, 34), f.message].join('  ')
    );
  }

  return lines.join('\n') + '\n';
}
