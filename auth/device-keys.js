// Each clinic device gets its own key pair to sign uploads.
import { generateKeyPairSync, sign } from 'node:crypto';

export const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');

export function signUpload(data) {
  return sign(null, Buffer.from(data), privateKey).toString('base64');
}
