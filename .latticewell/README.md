# Latticewell guard

This folder stops new **quantum-vulnerable crypto** (RSA, elliptic curves, Diffie-Hellman, classical-only TLS, and the other rules in the Latticewell catalog) from landing in this repo.

It checks only the lines you **add**, never code that was already here.

| Layer | Runs | Blocks |
|---|---|---|
| `hooks/pre-push` | on your laptop at every `git push` | the push |
| `.github/workflows/latticewell.yml` | on GitHub for every PR and push to `main` | the merge (once it is a required check) |

## Set up (once)
1. Every developer runs: `node .latticewell/lib/cli.js guard install` (needs Node 24+).
2. A repo admin opens **Settings → Branches → main → Require status checks** and adds **Latticewell quantum check**.

## When a push is blocked
Replace the line with the post-quantum version in the message (for example `generateKeyPairSync('ml-dsa-65')`).
If the use is intentional, add a comment **with a reason** on the line above:

```js
// latticewell-ignore LW013: verifying signatures from a partner that only supports ECDSA until 2027
```

An ignore without a reason still blocks. To ignore a rule for a whole path, add it to `config.json`:

```json
{ "failOn": "high", "ignore": [{ "rule": "LW037", "path": "legacy/**", "reason": "third-party API requires SHA-1" }] }
```

`failOn` can be `high` (default), `medium` or `info`.

## Run it by hand
```sh
node .latticewell/lib/cli.js scan .                                   # whole repo, with a score
node .latticewell/lib/cli.js scan . --diff origin/main..HEAD --fail-on-config   # what the hook checks
```

`lib/` is a copy of the Latticewell scanner (zero dependencies). If Latticewell itself fails, the hook lets the push through with a warning and the PR check still runs.
