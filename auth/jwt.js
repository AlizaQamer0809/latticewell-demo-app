// Signs and verifies login tokens (JWT) for the Acme Clinic API.
import { sign, verify } from 'node:crypto';
import { privateKey, publicKey } from './keys.js';

const JWT_OPTIONS = { algorithm: 'RS256', expiresInSeconds: 3600 };

const b64url = (data) => Buffer.from(data).toString('base64url');

export function signToken(userId) {
  const header = b64url(JSON.stringify({ alg: JWT_OPTIONS.algorithm, typ: 'JWT' }));
  const exp = Math.floor(Date.now() / 1000) + JWT_OPTIONS.expiresInSeconds;
  const payload = b64url(JSON.stringify({ sub: userId, exp }));
  const signature = sign('sha256', Buffer.from(`${header}.${payload}`), privateKey);
  return `${header}.${payload}.${b64url(signature)}`;
}

export function verifyToken(token) {
  const [header, payload, signature] = token.split('.');
  return verify('sha256', Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature, 'base64url'));
}
