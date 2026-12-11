// Latticewell guard (docs/GUARD.md). This file is also copied into protected repos (.latticewell/lib), so its
// static imports are node: built-ins only; protectRepo loads the app modules with import() when it runs.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOOKS_PATH = '.latticewell/hooks';

/** Points git at .latticewell/hooks so the pre-push hook runs on every push from this clone. */
export async function installHook(dir) {
  const hook = path.join(dir, HOOKS_PATH, 'pre-push');
  try { await fs.access(hook); } catch { throw new Error(`No hook at ${hook}. Merge the "Protect this repo" PR and git pull first.`); }
  await fs.chmod(hook, 0o755);
  await run('git', ['config', 'core.hooksPath', HOOKS_PATH], { cwd: dir, timeout: 5_000 });
  console.log('✔ Latticewell guard installed: pushes that add quantum-vulnerable crypto are now blocked.');
}

/** Copies the guard into a checked-out repo: .latticewell/{lib,hooks,config.json,README.md} + the workflow. */
export async function addGuardFiles(dir) {
  const templates = path.join(HERE, '..', 'templates', 'guard');
  const copy = async (from, to, mode) => {
    const dest = path.join(dir, to);
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await fs.copyFile(from, dest);
    if (mode) await fs.chmod(dest, mode);
  };
  for (const f of ['rules.js', 'scanner-core.js', 'cli.js', 'guard.js']) await copy(path.join(HERE, f), `.latticewell/lib/${f}`);
  await fs.writeFile(path.join(dir, '.latticewell/lib/package.json'), '{ "type": "module" }\n'); // ESM even if the repo is CommonJS
  await copy(path.join(templates, 'pre-push'), `${HOOKS_PATH}/pre-push`, 0o755);
  await copy(path.join(templates, 'README.md'), '.latticewell/README.md');
  try { await fs.access(path.join(dir, '.latticewell/config.json')); } // keep a repo's own failOn and ignores
  catch { await copy(path.join(templates, 'config.json'), '.latticewell/config.json'); }
  await copy(path.join(templates, 'latticewell.yml'), '.github/workflows/latticewell.yml');
}

const PROTECT_BODY = `## Protect this repo with Latticewell

After this PR is merged, new **quantum-vulnerable crypto** can't be pushed or merged here. Only lines that a change **adds** are checked, so existing code doesn't block anyone.

**What it adds**
- \`.latticewell/lib/\`: the Latticewell scanner (zero dependencies, needs Node 24+)
- \`.latticewell/hooks/pre-push\`: blocks a \`git push\` that adds quantum-vulnerable crypto
- \`.latticewell/config.json\`: \`failOn\` severity (default \`high\`) and ignores, each with a reason
- \`.github/workflows/latticewell.yml\`: the **Latticewell quantum check** on every PR and push to \`main\`

**After merging, two steps**
1. Each developer runs once: \`node .latticewell/lib/cli.js guard install\`
2. A repo admin: **Settings → Branches → protect \`main\` → Require status checks → Latticewell quantum check**

The hook can be skipped with \`git push --no-verify\`; the required check can't, so step 2 is the real gate.
To allow an intentional use, add \`latticewell-ignore LW0xx: <reason>\` on the line above it. Details: \`.latticewell/README.md\`.

_Opened by Latticewell._`;

/** Clone → add guard files → branch → PR, as the signed-in user when `token` is given. -> { prUrl, branch } */
export async function protectRepo(url, { token = null, author = null } = {}) {
  const { LwError } = await import('./errors.js');
  const { parseRepoUrl, removeDir } = await import('./repo.js');
  const gh = await import('./github.js');
  const { owner, name } = parseRepoUrl(url);
  await gh.ensureGhAuth(token);
  const dir = await gh.cloneForPush(owner, name, token);
  try {
    await addGuardFiles(dir);
    const base = await gh.getDefaultBranch(owner, name, token);
    const branch = gh.branchName('protect');
    const pushed = await gh.createBranchCommitPush(dir, branch, 'Latticewell: block new quantum-vulnerable crypto', { token, author });
    if (!pushed) throw new LwError('NOTHING_TO_FIX', 'This repo already has the current Latticewell guard.', 409);
    const prUrl = await gh.openPullRequest({ owner, name, base, head: branch, title: 'Protect this repo with Latticewell', body: PROTECT_BODY, token });
    return { prUrl, branch };
  } finally {
    await removeDir(dir);
  }
}
