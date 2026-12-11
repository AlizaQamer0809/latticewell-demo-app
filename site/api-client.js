// HTTPS client the site uses to call the lab-results partner API.
import https from 'node:https';

export const labAgent = new https.Agent({
  keepAlive: true,
  ecdhCurve: 'X25519MLKEM768:X25519:prime256v1',
  minVersion: 'TLSv1.2',
});

export function fetchLabResult(id) {
  return fetch(`https://labs.example.com/results/${encodeURIComponent(id)}`, { agent: labAgent });
}
