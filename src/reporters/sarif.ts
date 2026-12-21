import type { AuditReport, Severity } from '../types.js';

function mapSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

export function formatSarif(report: AuditReport): string {
  const uniqueRules = new Map<string, { id: string; shortDescription: { text: string }; help: { text: string } }>();

  for (const finding of report.findings) {
    if (!uniqueRules.has(finding.ruleId)) {
      uniqueRules.set(finding.ruleId, {
        id: finding.ruleId,
        shortDescription: { text: finding.ruleId },
        help: { text: finding.remediation },
      });
    }
  }

  const results = report.findings.map((finding) => {
    const entry: Record<string, unknown> = {
      ruleId: finding.ruleId,
      level: mapSarifLevel(finding.severity),
      message: {
        text: finding.message,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.file,
            },
          },
        },
      ],
      properties: {
        severity: finding.severity,
        scope: finding.scope,
        targetRef: finding.targetRef,
        evidenceHash: finding.evidenceHash,
        ...(finding.category ? { category: finding.category } : {}),
      },
    };

    if (finding.suppressed) {
      entry.suppressions = [
        {
          kind: 'external',
          justification: 'Suppressed via active .keurignore entry',
        },
      ];
    }

    return entry;
  });

  const sarifLog = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'keur',
            version: report.version,
            informationUri: 'https://github.com/ameer-agent-dev/keur',
            rules: [...uniqueRules.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarifLog, null, 2) + '\n';
}
