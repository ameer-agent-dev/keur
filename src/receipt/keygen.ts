import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { access, chmod, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { sha256Hex } from '../canonical-json.js';

export const PRIVATE_KEY_MODE = 0o600;
export const PUBLIC_KEY_MODE = 0o644;

export interface KeygenResult {
  privateKeyPath: string;
  publicKeyPath: string;
  publicKeyId: string;
  privateKeyMode: number;
}

export class KeygenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeygenError';
  }
}

export function computePublicKeyId(publicKey: KeyObject): string {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return sha256Hex(Buffer.from(der)).slice(0, 16);
}

async function fileExists(targetPath: string): Promise<boolean> {
  try {
    await access(targetPath);
    return true;
  } catch {
    return false;
  }
}

export async function generateKeypair(
  outDir: string,
  options: { force?: boolean } = {}
): Promise<KeygenResult> {
  await mkdir(outDir, { recursive: true });
  const privateKeyPath = path.join(outDir, 'keur.private.pem');
  const publicKeyPath = path.join(outDir, 'keur.public.pem');

  if (!options.force) {
    if ((await fileExists(privateKeyPath)) || (await fileExists(publicKeyPath))) {
      throw new KeygenError(
        `Key file already exists in ${outDir}. Pass --force to overwrite existing keys.`
      );
    }
  }

  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const publicKeyId = computePublicKeyId(publicKey);

  await writeFile(privateKeyPath, privatePem, { encoding: 'utf8', mode: PRIVATE_KEY_MODE });
  await chmod(privateKeyPath, PRIVATE_KEY_MODE);

  await writeFile(publicKeyPath, publicPem, { encoding: 'utf8', mode: PUBLIC_KEY_MODE });
  await chmod(publicKeyPath, PUBLIC_KEY_MODE);

  return {
    privateKeyPath,
    publicKeyPath,
    publicKeyId,
    privateKeyMode: PRIVATE_KEY_MODE,
  };
}
