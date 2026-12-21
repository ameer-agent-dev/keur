import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { sha256Hex } from '../src/canonical-json.js';
import type { AuditReport } from '../src/types.js';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(process.cwd(), '.test-dist', 'src', 'cli.js');
const CANARY = 'sk-canary-99999999999999999999';

async function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      encoding: 'utf8',
    });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

describe('keur secret redaction invariant', () => {
  it('never leaks raw canary secret in table, json, md, sarif, or signed receipt outputs', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'keur-redact-'));
    try {
      const wfDir = path.join(dir, 'workflows');
      await writeFile(
        path.join(dir, 'canary-wf.json'),
        JSON.stringify({
          name: 'Canary Workflow',
          active: true,
          settings: { errorWorkflow: 'wf-err', executionTimeout: 60 },
          nodes: [
            {
              id: '1',
              name: 'Secret Node',
              type: 'n8n-nodes-base.httpRequest',
              parameters: {
                apiKey: CANARY,
              },
            },
          ],
        }),
        'utf8'
      );

      // Move workflow into workflows/ directory
      const { mkdir, rename } = await import('node:fs/promises');
      await mkdir(wfDir, { recursive: true });
      await rename(path.join(dir, 'canary-wf.json'), path.join(wfDir, 'canary-wf.json'));

      const reportPath = path.join(dir, 'audit.json');
      const sarifPath = path.join(dir, 'audit.sarif.json');
      const mdPath = path.join(dir, 'audit.md');

      // Table output
      const tableRes = await runCli(['audit', '--workflows', wfDir, '--format', 'table']);
      assert.equal(tableRes.code, 1);
      assert.ok(!tableRes.stdout.includes(CANARY));
      assert.ok(!tableRes.stderr.includes(CANARY));

      // JSON output
      const jsonRes = await runCli(['audit', '--workflows', wfDir, '--format', 'json', '--out', reportPath]);
      assert.equal(jsonRes.code, 1);
      assert.ok(!jsonRes.stdout.includes(CANARY));
      assert.ok(!jsonRes.stderr.includes(CANARY));
      const reportRaw = await readFile(reportPath, 'utf8');
      assert.ok(!reportRaw.includes(CANARY));
      const report = JSON.parse(reportRaw) as AuditReport;
      const secretFinding = report.findings.find((f) => f.ruleId === 'HARDCODED_SECRET');
      assert.ok(secretFinding);
      assert.equal(secretFinding.evidenceHash, sha256Hex(CANARY));

      // Markdown output
      const mdRes = await runCli(['audit', '--workflows', wfDir, '--format', 'md', '--out', mdPath]);
      assert.equal(mdRes.code, 1);
      const mdRaw = await readFile(mdPath, 'utf8');
      assert.ok(!mdRaw.includes(CANARY));
      assert.ok(!mdRes.stdout.includes(CANARY));
      assert.ok(!mdRes.stderr.includes(CANARY));

      // SARIF output
      const sarifRes = await runCli(['audit', '--workflows', wfDir, '--format', 'sarif', '--out', sarifPath]);
      assert.equal(sarifRes.code, 1);
      const sarifRaw = await readFile(sarifPath, 'utf8');
      assert.ok(!sarifRaw.includes(CANARY));
      assert.ok(!sarifRes.stdout.includes(CANARY));
      assert.ok(!sarifRes.stderr.includes(CANARY));

      // Signed receipt
      const keyDir = path.join(dir, 'keys');
      const keyRes = await runCli(['keygen', '--out', keyDir]);
      assert.equal(keyRes.code, 0);

      const receiptPath = path.join(dir, 'receipt.json');
      const receiptRes = await runCli([
        'receipt',
        'create',
        '--report',
        reportPath,
        '--key',
        path.join(keyDir, 'keur.private.pem'),
        '--out',
        receiptPath,
      ]);
      assert.equal(receiptRes.code, 0);
      const receiptRaw = await readFile(receiptPath, 'utf8');
      assert.ok(!receiptRaw.includes(CANARY));
      assert.ok(!receiptRes.stdout.includes(CANARY));
      assert.ok(!receiptRes.stderr.includes(CANARY));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
