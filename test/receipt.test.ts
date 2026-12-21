import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { generateKeypair } from '../src/receipt/keygen.js';
import { createReceipt } from '../src/receipt/sign.js';
import { verifyReceipt } from '../src/receipt/verify.js';
import type { AuditReport } from '../src/types.js';

function sampleReport(marker: string): AuditReport {
  return {
    tool: 'keur',
    version: '0.1.0',
    generatedAtUtc: '2026-12-22T00:00:00.000Z',
    mode: 'single-tenant',
    summary: { critical: 0, high: 0, medium: 0, info: 0, suppressed: 0 },
    notices: [marker],
    findings: [],
  };
}

describe('keur signed receipts (Ed25519)', () => {
  it('generates keypair with 0600 private key and refuses overwrite unless force is set', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'keur-keygen-'));
    try {
      const result = await generateKeypair(dir);
      assert.equal(result.privateKeyMode, 0o600);
      assert.equal(result.publicKeyId.length, 16);

      const privStat = await stat(result.privateKeyPath);
      if (process.platform !== 'win32') {
        assert.equal(privStat.mode & 0o777, 0o600);
      } else {
        assert.ok(privStat.isFile());
      }

      const privPem = await readFile(result.privateKeyPath, 'utf8');
      const pubPem = await readFile(result.publicKeyPath, 'utf8');
      assert.ok(privPem.includes('BEGIN PRIVATE KEY'));
      assert.ok(pubPem.includes('BEGIN PUBLIC KEY'));

      await assert.rejects(() => generateKeypair(dir), /already exists/i);

      const forced = await generateKeypair(dir, { force: true });
      assert.equal(forced.publicKeyId.length, 16);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('verifies genesis and chained receipts and rejects 1-byte tamper in report, signature, or chain', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'keur-receipt-'));
    try {
      const keys = await generateKeypair(dir);
      const privPem = await readFile(keys.privateKeyPath, 'utf8');
      const pubPem = await readFile(keys.publicKeyPath, 'utf8');

      const report1 = sampleReport('run-1');
      const r1 = createReceipt(report1, privPem);
      assert.match(
        r1.receiptId,
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
      );
      assert.equal(r1.prevReceiptSha256, null);
      assert.equal(r1.publicKeyId, keys.publicKeyId);

      const v1 = verifyReceipt(r1, report1, pubPem);
      assert.equal(v1.valid, true, v1.reasons.join('; '));

      const report2 = sampleReport('run-2');
      const r2 = createReceipt(report2, privPem, r1);
      assert.ok(r2.prevReceiptSha256 !== null && r2.prevReceiptSha256.length === 64);

      const v2 = verifyReceipt(r2, report2, pubPem, r1);
      assert.equal(v2.valid, true, v2.reasons.join('; '));

      // 1-byte tamper in report2
      const tamperedReport: AuditReport = { ...report2, notices: ['run-3'] };
      const vTamperedReport = verifyReceipt(r2, tamperedReport, pubPem, r1);
      assert.equal(vTamperedReport.valid, false);

      // 1-byte tamper in r2 signature
      const sigChars = r2.signatureEd25519.split('');
      sigChars[0] = sigChars[0] === 'a' ? 'b' : 'a';
      const tamperedSigReceipt = { ...r2, signatureEd25519: sigChars.join('') };
      const vTamperedSig = verifyReceipt(tamperedSigReceipt, report2, pubPem, r1);
      assert.equal(vTamperedSig.valid, false);

      // Broken prevReceiptSha256 chain
      const fakePrev = { ...r1, receiptId: '00000000-0000-4000-8000-000000000000' };
      const vBrokenChain = verifyReceipt(r2, report2, pubPem, fakePrev);
      assert.equal(vBrokenChain.valid, false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
