// Each clinic device gets its own key pair to sign uploads.
import { generateKeyPairSync, sign } from 'node:crypto';

export const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });

export function signUpload(data) {
  return sign('sha256', Buffer.from(data), privateKey).toString('base64');
}
