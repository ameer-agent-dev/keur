import { createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import { canonicalJson, canonicalSha256 } from '../canonical-json.js';
import type { AuditReport, KeurReceipt, KeurReceiptUnsigned } from '../types.js';
import { computePublicKeyId } from './keygen.js';

export function createReceipt(
  report: AuditReport,
  privateKeyPem: string,
  prevReceipt?: KeurReceipt,
  issuedAtUtc?: string
): KeurReceipt {
  const privateKey = createPrivateKey(privateKeyPem);
  const publicKey = createPublicKey(privateKey);
  const publicKeyId = computePublicKeyId(publicKey);

  const unsigned: KeurReceiptUnsigned = {
    receiptVersion: '1.0',
    receiptId: randomUUID(),
    issuedAtUtc: issuedAtUtc ?? new Date().toISOString(),
    reportSha256: canonicalSha256(report),
    prevReceiptSha256: prevReceipt ? canonicalSha256(prevReceipt) : null,
    publicKeyId,
  };

  const payload = Buffer.from(canonicalJson(unsigned), 'utf8');
  const signature = sign(null, payload, privateKey).toString('hex');

  return {
    ...unsigned,
    signatureEd25519: signature,
  };
}
