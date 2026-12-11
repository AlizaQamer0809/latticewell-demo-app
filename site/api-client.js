// HTTPS client the site uses to call the lab-results partner API.
import https from 'node:https';

export const labAgent = new https.Agent({
  keepAlive: true,
  ecdhCurve: 'prime256v1',
  minVersion: 'TLSv1',
});

export function fetchLabResult(id) {
  return fetch(`https://labs.example.com/results/${encodeURIComponent(id)}`, { agent: labAgent });
}
