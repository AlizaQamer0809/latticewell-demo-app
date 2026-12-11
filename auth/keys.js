// Generates the key pair used to sign login tokens.
// A new key pair is created at every start, so no private key is ever stored in this repo.
import { generateKeyPairSync } from 'node:crypto';

export const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
