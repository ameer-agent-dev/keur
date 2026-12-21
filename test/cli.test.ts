import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(process.cwd(), '.test-dist', 'src', 'cli.js');
const CLEAN_DIR = path.resolve(process.cwd(), 'fixtures', 'clean');
const FAILING_DIR = path.resolve(process.cwd(), 'fixtures', 'failing');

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

describe('keur CLI end-to-end', () => {
  it('exits 0 on fixtures/clean', async () => {
    const res = await runCli([
      'audit',
      '--workflows',
      path.join(CLEAN_DIR, 'workflows'),
      '--compose',
      path.join(CLEAN_DIR, 'docker-compose.yml'),
      '--env',
      path.join(CLEAN_DIR, '.env.example'),
      '--ram-mb',
      '8192',
      '--as-of',
      '2026-12-22',
      '--format',
      'json',
    ]);
    assert.equal(res.code, 0, res.stderr);
    const report = JSON.parse(res.stdout) as { summary: { critical: number; high: number } };
    assert.equal(report.summary.critical, 0);
    assert.equal(report.summary.high, 0);
  });

  it('exits 1 on fixtures/failing and emits valid SARIF v2.1.0 output', async () => {
    const res = await runCli([
      'audit',
      '--workflows',
      path.join(FAILING_DIR, 'workflows'),
      '--compose',
      path.join(FAILING_DIR, 'docker-compose.yml'),
      '--env',
      path.join(FAILING_DIR, '.env.example'),
      '--ram-mb',
      '4096',
      '--mode',
      'agency',
      '--as-of',
      '2026-12-22',
      '--format',
      'sarif',
    ]);
    assert.equal(res.code, 1);
    const sarif = JSON.parse(res.stdout) as {
      version: string;
      $schema: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; level: string }>;
      }>;
    };
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.$schema.includes('sarif'));
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0]!.tool.driver.name, 'keur');
    assert.ok(sarif.runs[0]!.results.length >= 6);
    assert.ok(sarif.runs[0]!.results.some((r) => r.ruleId === 'SUL_MULTI_CLIENT'));
  });

  it('exits 2 on missing workflows directory', async () => {
    const res = await runCli(['audit', '--workflows', path.join(CLEAN_DIR, 'does-not-exist')]);
    assert.equal(res.code, 2);
  });

  it('verifies valid receipt chain with exit 0 and tampered report with exit 1', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'keur-cli-receipt-'));
    try {
      const keyDir = path.join(dir, 'keys');
      const reportPath = path.join(dir, 'audit.json');
      const r1Path = path.join(dir, 'r1.json');
      const r2Path = path.join(dir, 'r2.json');

      const kg = await runCli(['keygen', '--out', keyDir]);
      assert.equal(kg.code, 0, kg.stderr);

      const audit = await runCli([
        'audit',
        '--workflows',
        path.join(CLEAN_DIR, 'workflows'),
        '--as-of',
        '2026-12-22',
        '--format',
        'json',
        '--out',
        reportPath,
      ]);
      assert.equal(audit.code, 0, audit.stderr);

      const c1 = await runCli([
        'receipt',
        'create',
        '--report',
        reportPath,
        '--key',
        path.join(keyDir, 'keur.private.pem'),
        '--out',
        r1Path,
      ]);
      assert.equal(c1.code, 0, c1.stderr);

      const c2 = await runCli([
        'receipt',
        'create',
        '--report',
        reportPath,
        '--key',
        path.join(keyDir, 'keur.private.pem'),
        '--prev',
        r1Path,
        '--out',
        r2Path,
      ]);
      assert.equal(c2.code, 0, c2.stderr);

      const v2 = await runCli([
        'receipt',
        'verify',
        '--receipt',
        r2Path,
        '--report',
        reportPath,
        '--pubkey',
        path.join(keyDir, 'keur.public.pem'),
        '--prev',
        r1Path,
      ]);
      assert.equal(v2.code, 0, v2.stderr);

      // Tamper 1 byte in audit.json
      const rawReport = await readFile(reportPath, 'utf8');
      const tampered = rawReport.replace('"single-tenant"', '"agency"');
      await writeFile(reportPath, tampered, 'utf8');

      const vTampered = await runCli([
        'receipt',
        'verify',
        '--receipt',
        r2Path,
        '--report',
        reportPath,
        '--pubkey',
        path.join(keyDir, 'keur.public.pem'),
        '--prev',
        r1Path,
      ]);
      assert.equal(vTampered.code, 1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
