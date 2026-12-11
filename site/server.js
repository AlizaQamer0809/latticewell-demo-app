// Acme Clinic API: a tiny HTTPS server used as the "live site" in the Latticewell demo.
// Run `npm run cert` once, then `npm start`. It listens on https://localhost:8443.
import https from 'node:https';
import fs from 'node:fs';

const PORT = 8443;

if (!fs.existsSync('certs/key.pem') || !fs.existsSync('certs/cert.pem')) {
  console.error('No certificate found. Run `npm run cert` first.');
  process.exit(1);
}

const tlsOptions = {
  key: fs.readFileSync('certs/key.pem'),
  cert: fs.readFileSync('certs/cert.pem'),
  ecdhCurve: 'X25519MLKEM768:X25519:prime256v1',
  minVersion: 'TLSv1.2',
};

https
  .createServer(tlsOptions, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ service: 'Acme Clinic API', status: 'ok' }));
  })
  .listen(PORT, () => {
    console.log(`Acme Clinic API on https://localhost:${PORT} (key exchange: ${tlsOptions.ecdhCurve})`);
  });
