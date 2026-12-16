// Dev-only DKIM key for the fake *.test zone. Generated on first use and shared
// (through a file) between the server and the `simulate-reply` script.
import crypto from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { config } from '../config.js';

let cached: string | null = null;

export function devDkimPrivateKeyPem(): string {
  if (cached) return cached;
  if (!existsSync(config.devDkimKeyPath)) {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    writeFileSync(config.devDkimKeyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), {
      mode: 0o600,
    });
  }
  cached = readFileSync(config.devDkimKeyPath, 'utf8');
  return cached;
}

export function devDkimPublicKeyB64(): string {
  const pub = crypto.createPublicKey(devDkimPrivateKeyPem());
  return pub.export({ type: 'spki', format: 'der' }).toString('base64');
}
