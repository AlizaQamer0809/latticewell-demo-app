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
        ruleId: r.id, title: r.title, severity: r.sev, category: r.cat, file, line: i + 1,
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

// ---------- endpoints: every host the code talks to ----------
// Only the host and port are kept, never the full URL (query strings can hold API keys).
const URL_RE = /\b(https?|wss?):\/\/([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63})(?::(\d{1,5}))?(\/[^\s'"`)<>\]]*)?/g;
const NOT_ENDPOINTS = /(^|\.)(example\.(com|org|net)|localhost|w3\.org|json-schema\.org|schema\.org|schemas\.(android|microsoft|xmlsoap)\.com|xmlsoap\.org|purl\.org|xmlns\.com|ietf\.org|developer\.mozilla\.org|nodejs\.org|npmjs\.(com|org)|stackoverflow\.com|wikipedia\.org|apache\.org|opensource\.org|creativecommons\.org|reactnative\.dev|reactjs\.org|react\.dev|github\.com|gitlab\.com|bitbucket\.org|test|invalid|local)$/i;
const COMMENT_RE = /^\s*(\/\/|#|\*|\/\*|<!--|;|--)/;
// Last labels that are file types or config keys, not TLDs (e.g. git's `http.https://github.com.extraheader`).
const FILE_SUFFIX = /\.(helper|extraheader|js|mjs|ts|tsx|jsx|json|html?|css|png|jpe?g|svg|gif|map|txt|xml|ya?ml)$/i;
const VENDORS = [
  ['googleapis.com', 'Google'], ['google.com', 'Google'], ['gstatic.com', 'Google'], ['firebaseio.com', 'Google Firebase'],
  ['firebaseapp.com', 'Google Firebase'], ['cloudfunctions.net', 'Google Cloud'], ['run.app', 'Google Cloud'], ['google-analytics.com', 'Google'],
  ['amazonaws.com', 'AWS'], ['cloudfront.net', 'AWS CloudFront'], ['windows.net', 'Microsoft Azure'], ['azurewebsites.net', 'Microsoft Azure'],
  ['azure.com', 'Microsoft Azure'], ['azureedge.net', 'Microsoft Azure'], ['microsoft.com', 'Microsoft'], ['microsoftonline.com', 'Microsoft'],
  ['stripe.com', 'Stripe'], ['paypal.com', 'PayPal'], ['braintreegateway.com', 'Braintree'], ['squareup.com', 'Square'], ['adyen.com', 'Adyen'],
  ['apple.com', 'Apple'], ['icloud.com', 'Apple'], ['facebook.com', 'Meta'], ['facebook.net', 'Meta'], ['fbcdn.net', 'Meta'], ['instagram.com', 'Meta'],
  ['sentry.io', 'Sentry'], ['segment.io', 'Segment'], ['segment.com', 'Segment'], ['mixpanel.com', 'Mixpanel'], ['amplitude.com', 'Amplitude'],
  ['branch.io', 'Branch'], ['onesignal.com', 'OneSignal'], ['intercom.io', 'Intercom'], ['zendesk.com', 'Zendesk'], ['twilio.com', 'Twilio'],
  ['sendgrid.net', 'SendGrid'], ['sendgrid.com', 'SendGrid'], ['mailgun.net', 'Mailgun'], ['algolia.net', 'Algolia'], ['algolianet.com', 'Algolia'],
  ['mapbox.com', 'Mapbox'], ['cloudflare.com', 'Cloudflare'], ['auth0.com', 'Auth0'], ['okta.com', 'Okta'], ['githubusercontent.com', 'GitHub'],
  ['api.github.com', 'GitHub'], ['unpkg.com', 'unpkg'], ['jsdelivr.net', 'jsDelivr'], ['cloudinary.com', 'Cloudinary'], ['contentful.com', 'Contentful'],
  ['shopify.com', 'Shopify'], ['salesforce.com', 'Salesforce'], ['hubspot.com', 'HubSpot'], ['punchh.com', 'Punchh'], ['olo.com', 'Olo'],
  ['launchdarkly.com', 'LaunchDarkly'], ['datadoghq.com', 'Datadog'], ['newrelic.com', 'New Relic'], ['bugsnag.com', 'Bugsnag'],
  ['expo.dev', 'Expo'], ['expo.io', 'Expo'], ['codepush.appcenter.ms', 'Microsoft App Center'], ['appcenter.ms', 'Microsoft App Center'],
  ['vercel.app', 'Vercel'], ['netlify.app', 'Netlify'], ['herokuapp.com', 'Heroku'], ['supabase.co', 'Supabase'], ['plaid.com', 'Plaid'],
  ['pusher.com', 'Pusher'], ['pusherapp.com', 'Pusher'],
];
/** "Stripe" for api.stripe.com, null for hosts we don't recognize (probably the app's own). */
export function vendorOf(host) {
  const h = host.toLowerCase();
  return VENDORS.find(([d]) => h === d || h.endsWith(`.${d}`))?.[1] ?? null;
}

/** Hosts in any text (minified bundles included): [{ host, port, scheme }]. Same filters as findEndpoints. */
export function endpointsInText(text) {
  const out = [];
  for (const m of String(text).matchAll(URL_RE)) {
    const [, scheme, host, port, urlPath = ''] = m;
    if (NOT_ENDPOINTS.test(host) || FILE_SUFFIX.test(host) || /\.(dtd|xsd)$|\/DTDs\//i.test(urlPath)) continue;
    const sch = scheme.toLowerCase();
    out.push({ host: host.toLowerCase(), port: port ? Number(port) : (sch === 'http' || sch === 'ws' ? 80 : 443), scheme: sch });
  }
  return out;
}

/** Hosts in one file's lines: [{ host, port, scheme, line }]. Skips comments, docs links and example domains. */
export function findEndpoints(lines) {
  const out = [];
  lines.forEach((text, i) => {
    if (COMMENT_RE.test(text) || text.length > 5_000) return;
    for (const m of text.matchAll(URL_RE)) {
      const [, scheme, host, port, urlPath = ''] = m;
      if (NOT_ENDPOINTS.test(host) || FILE_SUFFIX.test(host) || /\.(dtd|xsd)$|\/DTDs\//i.test(urlPath)) continue;
      const s = scheme.toLowerCase();
      out.push({ host: host.toLowerCase(), port: port ? Number(port) : (s === 'http' || s === 'ws' ? 80 : 443), scheme: s, line: i + 1 });
    }
  });
  return out;
}

const MAX_ENDPOINTS = 40;

/** Groups raw endpoint hits by host and port, most-used first. */
function collectEndpoints(hits) {
  const byKey = new Map();
  for (const h of hits) {
    const key = `${h.host}:${h.port}:${h.scheme === 'https' || h.scheme === 'wss'}`;
    let e = byKey.get(key);
    if (!e) byKey.set(key, e = { host: h.host, port: h.port, scheme: h.scheme, encrypted: h.scheme === 'https' || h.scheme === 'wss', vendor: vendorOf(h.host), count: 0, locations: [] });
    e.count++;
    if (e.locations.length < 3) e.locations.push({ file: h.file, line: h.line });
  }
  return [...byKey.values()].sort((a, b) => b.count - a.count || a.host.localeCompare(b.host)).slice(0, MAX_ENDPOINTS);
}

// ---------- blind spots: evidence of what static rules and handshakes can't judge ----------
// Each signal says "look here": it never gives a verdict. Labels are names only (env var names, schemes and
// hosts, storage APIs), never values: connection strings can hold passwords, so userinfo is skipped.
const SIGNALS = [
  { key: 'runtime', re: /\b(?:create(?:Cipheriv|Decipheriv|Sign|Verify|Hmac|Hash)|generateKeyPair(?:Sync)?)\(\s*(?![\s'"`])([A-Za-z_$][\w$.]*)\s*[,)]|crypto\.subtle\.\w+\(\s*(?![\s{'"`])([A-Za-z_$][\w$.]*)|\bCipher\.getInstance\(\s*(?![\s"])([A-Za-z_][\w.]*)|\balgorithms?\s*:\s*(?![\s\['"`])([A-Za-z_$][\w$.]*)/g,
    label: m => m.slice(1).find(Boolean) },
  { key: 'internal', re: /\b(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mqtts?|kafka|nats|sqlserver|ldaps?|sftp|ftp|smtps?):\/\/(?:[^\s@'"`/]*@)?([A-Za-z0-9.-]+)?/gi,
    label: m => `${m[1].toLowerCase()}://${m[2] ?? '…'}` },
  { key: 'deployHosts', re: /\b(?:process\.env|import\.meta\.env|Config|BuildConfig|os\.environ(?:\.get)?|os\.getenv|getenv|ENV)\s*(?:\?\.|\.|\[\s*['"]|\(\s*['"])([A-Z][A-Z0-9_]*(?:URL|URI|HOST|ENDPOINT|DOMAIN|BASE|API)[A-Z0-9_]*)/g,
    label: m => m[1] },
  { key: 'deployHosts', re: /(?<![.\w])(?:environment|env|appConfig|config)\.([A-Za-z_]*(?:Url|URL|Uri|Host|Endpoint|Domain|BaseUrl)[A-Za-z0-9_]*)\b/g,
    label: m => m[1] },
  { key: 'atRest', re: /\b(AsyncStorage|localStorage|sessionStorage|MMKV|SQLite|openDatabase|Realm|indexedDB|EncryptedStorage|Keychain|SecureStore|PutObjectCommand|putObject)\b/g,
    label: m => m[1] },
];
const TLS_SCHEMES = /^(mongodb\+srv|rediss|amqps|mqtts|ldaps|sftp|smtps):/;
const SECURE_STORES = new Set(['EncryptedStorage', 'Keychain', 'SecureStore']);
const NATIVE_RE = /\.(jar|aar|so|a|dylib|dll|wasm)$|\.(xc)?framework\//i;
const NATIVE_MANIFESTS = /(^|\/)(Podfile(\.lock)?|build\.gradle(\.kts)?|Package\.resolved|Cartfile)$/;

/** -> [{ key, label, line }] for one file's lines. */
export function findSignals(lines) {
  const out = [];
  lines.forEach((text, i) => {
    if (COMMENT_RE.test(text) || text.length > 5_000) return;
    for (const sig of SIGNALS) {
      for (const m of text.matchAll(sig.re)) {
        const label = sig.label(m);
        if (label && !/^(undefined|null|true|false)$/.test(label)) out.push({ key: sig.key, label, line: i + 1 });
      }
    }
  });
  return out;
}

/** Groups signals per blind spot: count, distinct labels (max 15) and the first 5 locations. */
function collectSignals(hits, allFiles) {
  const spots = {};
  for (const key of ['runtime', 'internal', 'deployHosts', 'atRest']) spots[key] = { count: 0, items: [], locations: [] };
  for (const h of hits) {
    const s = spots[h.key];
    s.count++;
    let item = s.items.find(x => x.label === h.label);
    if (!item && s.items.length < 15) {
      item = { label: h.label, count: 0 };
      if (h.key === 'internal') item.encrypted = TLS_SCHEMES.test(h.label);
      if (h.key === 'atRest') item.encrypted = SECURE_STORES.has(h.label);
      s.items.push(item);
    }
    if (item) item.count++;
    if (s.locations.length < 5) s.locations.push({ file: h.file, line: h.line });
  }
  for (const s of Object.values(spots)) s.items.sort((a, b) => b.count - a.count);
  const binaries = allFiles.filter(f => NATIVE_RE.test(f));
  spots.native = {
    count: binaries.length,
    items: [...new Set(binaries.map(f => f.match(/[^/]+\.(?:xc)?framework(?=\/)/)?.[0] ?? f.split('/').pop()))].slice(0, 15).map(label => ({ label })),
    locations: [],
    manifests: allFiles.filter(f => NATIVE_MANIFESTS.test(f) && !shouldSkip(f)).slice(0, 10),
  };
  return spots;
}

/** Scans a folder in place (read-only). -> { filesScanned, findings, endpoints, blindSpots } */
export async function scanDirectory(dir) {
  const listed = await listFiles(dir);
  const files = listed.filter(f => !shouldSkip(f));
  if (files.length > MAX_FILES) throw tooBig();
  const all = [];
  const hits = [];
  const signals = [];
  let filesScanned = 0;
  for (const rel of files) {
    const text = await readText(path.join(dir, rel));
    if (text === null) continue;
    filesScanned++;
    const lines = text.split(/\r?\n/);
    all.push(...scanLines(rel, lines));
    for (const e of findEndpoints(lines)) hits.push({ ...e, file: rel });
    for (const g of findSignals(lines)) signals.push({ ...g, file: rel });
  }
  return { filesScanned, findings: finalize(all), endpoints: collectEndpoints(hits), blindSpots: collectSignals(signals, listed) };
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
