# latticewell-demo-app

> ⚠️ **Intentionally insecure.** This is a test target for the Latticewell hackathon demo. It uses classical (non-post-quantum) cryptography on purpose. Do not use any of it in production.

A tiny “Acme Clinic API” with the kinds of crypto a real app has: login tokens, an HTTPS server, an nginx config, an SSH config, a Dockerfile and a Python encryption script. The planted weaknesses and the expected scan result are in [EXPECTED_FINDINGS.md](EXPECTED_FINDINGS.md).

No secrets are stored here: keys and the localhost certificate are generated when you run it, and `certs/` is ignored by git.

## Run the live site
Needs Node 24 or newer (for the post-quantum check to work against it) and `openssl`.

```sh
npm run cert    # creates a self-signed certificate in certs/
npm start       # https://localhost:8443, restarts automatically when files change
```

Before the fix, the site only offers `prime256v1` key exchange, so a post-quantum check reports **Not safe**. After the Latticewell fix PR is merged and you `git pull`, the server restarts by itself and the check reports **Safe**.

## Reset after a demo
The start state is tagged `demo-start`. Steps: `docs/SPEC.md` §12 in the latticewell-poc repo.
