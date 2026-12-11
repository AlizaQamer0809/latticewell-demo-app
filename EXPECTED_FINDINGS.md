# Expected findings (answer key)

Every weakness below was planted on purpose. A Latticewell scan of this repo should report **exactly these 10 findings** and a **score of 29 (At risk)**.
Rules and scoring: `docs/SPEC.md` §5 in the latticewell-poc repo.

| # | Rule | Severity | File:line | What it is | Auto-fix |
|---|---|---|---|---|---|
| 1 | LW001 | High | `auth/keys.js:5` | RSA-2048 key pair generated to sign login tokens | No (report only) |
| 2 | LW002 | High | `auth/jwt.js:5` | Login tokens signed with RS256 (RSA) | No (report only) |
| 3 | LW003 | High | `site/server.js:16` | Live site pinned to `prime256v1`: no post-quantum key exchange | **Yes** |
| 4 | LW004 | High | `nginx/nginx.conf:12` | `ssl_ecdh_curve prime256v1`: no hybrid ML-KEM | **Yes** |
| 5 | LW005 | Medium | `nginx/nginx.conf:11` | TLS 1.1 still enabled | **Yes** |
| 6 | LW006 | High | `scripts/encrypt.py:10` | Patient notes encrypted with RSA-2048 | No (report only) |
| 7 | LW007 | Info | `scripts/encrypt.py:16` | Exports signed with ECDSA P-256: plan a move to ML-DSA | No (report only) |
| 8 | LW008 | Medium | `Dockerfile:1` | Container runs Node 20 (`node:20-bullseye`) | **Yes** |
| 9 | LW009 | Medium | `.nvmrc:1` | Node runtime 20 | **Yes** |
| 10 | LW010 | Medium | `ssh/sshd_config:5` | SSH key exchange is classical-only | **Yes** |

**Totals:** 5 high, 4 medium, 1 info → score `100 − 50 − 20 − 1 = 29`.

**After the fix PR is merged:** findings 3, 4, 5, 8, 9 and 10 are gone. 3 high and 1 info remain → **score 69 (Partially ready)**. The live check on `localhost:8443` changes from **Not safe** to **Safe** (`prime256v1 → X25519MLKEM768`).

Not findings (must not be reported): anything in `*.md` files, `scripts/make-cert.sh`, `package.json` (no `engines` field).
