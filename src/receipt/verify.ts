import { createPublicKey, verify } from 'node:crypto';
import { canonicalJson, canonicalSha256 } from '../canonical-json.js';
import type { AuditReport, KeurReceipt, KeurReceiptUnsigned } from '../types.js';
import { computePublicKeyId } from './keygen.js';

export interface VerifyResult {
  valid: boolean;
  reasons: string[];
}

export function verifyReceipt(
  receipt: KeurReceipt,
  report: AuditReport,
  publicKeyPem: string,
  prevReceipt?: KeurReceipt
): VerifyResult {
  const reasons: string[] = [];

  if (receipt.receiptVersion !== '1.0') {
    reasons.push(`Unsupported receiptVersion: ${String(receipt.receiptVersion)}`);
  }

  const expectedReportHash = canonicalSha256(report);
  if (receipt.reportSha256 !== expectedReportHash) {
    reasons.push('Report SHA-256 mismatch: report has been modified since receipt issuance.');
  }

  if (prevReceipt) {
    const expectedPrevHash = canonicalSha256(prevReceipt);
    if (receipt.prevReceiptSha256 !== expectedPrevHash) {
      reasons.push('Previous receipt chain mismatch: prevReceiptSha256 does not match --prev receipt.');
    }
  }

  const publicKey = createPublicKey(publicKeyPem);
  const expectedKeyId = computePublicKeyId(publicKey);
  if (receipt.publicKeyId !== expectedKeyId) {
    reasons.push(`Public key ID mismatch: receipt expects ${receipt.publicKeyId}, provided key is ${expectedKeyId}.`);
  }

  const unsigned: KeurReceiptUnsigned = {
    receiptVersion: receipt.receiptVersion,
    receiptId: receipt.receiptId,
    issuedAtUtc: receipt.issuedAtUtc,
    reportSha256: receipt.reportSha256,
    prevReceiptSha256: receipt.prevReceiptSha256,
    publicKeyId: receipt.publicKeyId,
  };

  if (!/^[0-9a-f]{128}$/i.test(receipt.signatureEd25519)) {
    reasons.push('Malformed Ed25519 signature format.');
  } else {
    const payload = Buffer.from(canonicalJson(unsigned), 'utf8');
    const sigBuf = Buffer.from(receipt.signatureEd25519, 'hex');
    const sigOk = verify(null, payload, publicKey, sigBuf);
    if (!sigOk) {
      reasons.push('Invalid Ed25519 signature.');
    }
  }

  return {
    valid: reasons.length === 0,
    reasons,
  };
}
