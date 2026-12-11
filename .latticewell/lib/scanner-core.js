// Pure scanning: everything the guard needs, nothing else. The guard copies this file into other
// repos (.latticewell/lib), so it may import only node: built-ins and ./rules.js.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import path from 'node:path';
import { RULES, isFixable } from './rules.js';

const run = promisify(execFile);
const GIT_OPTS = { timeout: 30_000, maxBuffer: 64 * 1024 * 1024, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } };

export const SEV_RANK = { high: 3, medium: 2, info: 1 };
const MAX_BYTES = 512 * 1024;
const MAX_FILES = 50_000;
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', 'Pods', '.angular', '.wrangler', '.gradle',
  'DerivedData', 'coverage', '.latticewell']);
const SKIP_FILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml']);

/** True for paths we never scan (SPEC §5). `rel` uses / separators. */
export function shouldSkip(rel) {
  const parts = rel.split('/');
  if (parts.slice(0, -1).some(p => SKIP_DIRS.has(p))) return true;
  const name = parts.at(-1).toLowerCase();
  return SKIP_FILES.has(name) || /\.(lock|min\.js|map|md)$/.test(name);
}

// ---------- masking: no secret value ever leaves this module ----------
const SECRET_RULE = RULES.find(r => r.id === 'LW012');
const KEY_RULE = RULES.find(r => r.id === 'LW034');
const SECRET_G = new RegExp(SECRET_RULE.re.source, 'gi');

/** The line with every hard-coded secret value replaced by ****; private-key lines are hidden completely. */
export function maskLine(line) {
  if (KEY_RULE.re.test(line)) return '[private key hidden]';
  return line.replace(SECRET_G, (m, _name, value) => {
    const at = m.lastIndexOf(value);
    return m.slice(0, at) + '****' + m.slice(at + value.length);
  });
}

function snippetOf(rule, match, line) {
  let s = maskLine(line);
  // Belt and braces: if the secret value somehow survived masking, hide the whole line.
  if (rule.mask && match[2] && s.includes(match[2])) s = '[secret hidden]';
  s = s.trim();
  return s.length > 200 ? s.slice(0, 199) + '…' : s;
}

// ---------- ignores: "latticewell-ignore LW013, LW001: <reason>" on the line or the line above ----------
const IGNORE_RE = /latticewell-ignore\s+(LW\d{3}(?:\s*,\s*LW\d{3})*)\s*:\s*(.*)$/;

function inlineIgnore(lines, i, ruleId) {
  for (const text of [lines[i], lines[i - 1]]) {
    const m = text?.match(IGNORE_RE);
    if (!m || !m[1].split(/\s*,\s*/).includes(ruleId)) continue;
    const reason = m[2].replace(/\s*(\*\/|-->|#}|%>)\s*$/, '').trim();
    if (reason) return reason; // no reason = not ignored (GUARD.md)
  }
  return null;
}

// ---------- scanning ----------

/**
 * Runs every rule that applies to `file` over its lines. `onlyLines` (a Set of 1-based line numbers)
 * limits the scan to those lines, for diff mode. Returns findings without ids, in line order.
 */
export function scanLines(file, lines, onlyLines = null) {
  const rules = RULES.filter(r => r.files(file));
  const findings = [];
  if (!rules.length) return findings;
  lines.forEach((text, i) => {
    if (onlyLines && !onlyLines.has(i + 1)) return;
    for (const r of rules) {
      const m = text.match(r.re);
      if (!m || (r.check && !r.check(m[1] ?? m[0], m, text))) continue;
      const finding = {
        ruleId: r.id, title: r.title, severity: r.sev, file, line: i + 1,
        snippet: snippetOf(r, m, text), explanation: r.explanation, hint: r.hint, tier: r.fix,
        fixable: isFixable(r, file),
      };
      const ignored = inlineIgnore(lines, i, r.id);
      if (ignored) finding.ignored = ignored;
      findings.push(finding);
    }
  });
  return findings;
}

/** Sorts high → medium → info, then file and line, and numbers the findings f1, f2, … */
export function finalize(findings) {
  findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.file.localeCompare(b.file)
    || a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  return findings.map((f, i) => ({ id: `f${i + 1}`, ...f }));
}

/** Text content, or null for binary files, files over 512 KB and anything that isn't a regular file. */
function toText(buf) {
  if (buf.length > MAX_BYTES || buf.includes(0)) return null;
  return buf.toString('utf8');
}

async function readText(abs) {
  try {
    const st = await fs.lstat(abs);
    if (!st.isFile() || st.size > MAX_BYTES) return null;
    return toText(await fs.readFile(abs));
  } catch {
    return null; // deleted, unreadable or racing with an edit: skip it
  }
}

/** Files git would commit (tracked + untracked, minus ignored); falls back to walking the folder. */
async function listFiles(dir) {
  try {
    const { stdout } = await run('git', ['ls-files', '-co', '--exclude-standard', '-z'], { ...GIT_OPTS, cwd: dir });
    return [...new Set(stdout.split('\0').filter(Boolean))];
  } catch {
    return walk(dir);
  }
}

async function walk(dir) {
  const out = [];
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try { entries = await fs.readdir(path.join(dir, rel), { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) stack.push(child); }
      else if (e.isFile()) {
        out.push(child);
        if (out.length > MAX_FILES) throw tooBig();
      }
    }
  }
  return out;
}

function tooBig() {
  const err = new Error(`This folder has more than ${MAX_FILES.toLocaleString('en')} files. Pick the project folder itself.`);
  err.code = 'TOO_MANY_FILES';
  return err;
}

/** Scans a folder in place (read-only). -> { filesScanned, findings } */
export async function scanDirectory(dir) {
  const files = (await listFiles(dir)).filter(f => !shouldSkip(f));
  if (files.length > MAX_FILES) throw tooBig();
  const all = [];
  let filesScanned = 0;
  for (const rel of files) {
    const text = await readText(path.join(dir, rel));
    if (text === null) continue;
    filesScanned++;
    all.push(...scanLines(rel, text.split(/\r?\n/)));
  }
  return { filesScanned, findings: finalize(all) };
}

// ---------- diff mode (guard) ----------
const REF_RE = /^[A-Za-z0-9][\w./~^-]*$/;

/** Splits "base..head" and validates both refs so nothing reaches git as an option. */
export function parseRange(range) {
  const parts = String(range).split('..');
  if (parts.length !== 2 || !parts.every(p => REF_RE.test(p) && !p.includes('..'))) {
    throw new Error(`Bad --diff range "${range}". Use <base>..<head>, for example origin/main..HEAD`);
  }
  return { base: parts[0], head: parts[1] };
}

/** Added line numbers per file, from `git diff --unified=0`. -> Map<file, Set<line>> */
export function parseUnifiedDiff(out) {
  const added = new Map();
  let file = null, n = 0, inHunk = false;
  for (const l of out.split('\n')) {
    if (l.startsWith('diff --git ')) { inHunk = false; file = null; continue; }
    if (!inHunk && l.startsWith('+++ ')) {
      const p = l.slice(4);
      file = p === '/dev/null' ? null : p.replace(/^"?b\//, '').replace(/"$/, '');
      if (file && !added.has(file)) added.set(file, new Set());
      continue;
    }
    const h = l.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (h) { n = Number(h[1]); inHunk = true; continue; }
    if (!inHunk || !file) continue;
    if (l.startsWith('+')) added.get(file).add(n++);
    else if (l.startsWith(' ')) n++;
  }
  return added;
}

/** Scans only the lines added between two commits, with their real line numbers. -> { filesScanned, findings } */
export async function scanDiff(dir, range) {
  const { base, head } = parseRange(range);
  const { stdout } = await run('git',
    ['-c', 'core.quotePath=false', 'diff', '--unified=0', '--no-color', '--no-ext-diff', '-M', '--diff-filter=AMR', base, head, '--'],
    { ...GIT_OPTS, cwd: dir });
  const all = [];
  let filesScanned = 0;
  for (const [file, lines] of parseUnifiedDiff(stdout)) {
    if (!lines.size || shouldSkip(file) || !RULES.some(r => r.files(file))) continue;
    const { stdout: buf } = await run('git', ['show', `${head}:${file}`], { ...GIT_OPTS, cwd: dir, encoding: 'buffer' });
    const text = toText(buf);
    if (text === null) continue;
    filesScanned++;
    all.push(...scanLines(file, text.split(/\r?\n/), lines));
  }
  return { filesScanned, findings: finalize(all) };
}

// ---------- score, config, blocking ----------

/** SPEC §5: score = max(0, 100 − 10·high − 5·medium − 1·info). */
export function computeScore(findings) {
  const counts = { high: 0, medium: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  const score = Math.max(0, 100 - 10 * counts.high - 5 * counts.medium - counts.info);
  const grade = score >= 80 ? 'Ready' : score >= 50 ? 'Partially ready' : 'At risk';
  return { score, grade, counts };
}

/** .latticewell/config.json -> { failOn, ignore }. Missing file = defaults; broken file throws. */
export async function loadConfig(dir) {
  let raw;
  try { raw = await fs.readFile(path.join(dir, '.latticewell', 'config.json'), 'utf8'); }
  catch (e) { if (e.code === 'ENOENT') return { failOn: 'high', ignore: [] }; throw e; }
  let c;
  try { c = JSON.parse(raw); } catch (e) { throw new Error(`.latticewell/config.json is not valid JSON (${e.message})`); }
  return { failOn: SEV_RANK[c.failOn] ? c.failOn : 'high', ignore: Array.isArray(c.ignore) ? c.ignore : [] };
}

const globToRe = g => new RegExp('^' + g.split('**').map(s => s.split('*').map(t => t.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')).join('.*') + '$');

/** A config ignore applies when the rule matches ("*" = any), the path glob matches, and it has a reason. */
function configIgnore(ignore, f) {
  return ignore.find(e => e && typeof e.reason === 'string' && e.reason.trim()
    && (e.rule === f.ruleId || e.rule === '*')
    && (!e.path || globToRe(e.path).test(f.file) || f.file.startsWith(e.path.replace(/\/?$/, '/'))));
}

/** Findings that block a push or merge: at or above failOn and not ignored with a reason. */
export function blockingFindings(findings, { failOn = 'high', ignore = [] } = {}) {
  const min = SEV_RANK[failOn] ?? SEV_RANK.high;
  return findings.filter(f => SEV_RANK[f.severity] >= min && !f.ignored && !configIgnore(ignore, f));
}
