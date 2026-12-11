#!/usr/bin/env node
// Latticewell from the terminal. The guard copies this file into other repos (.latticewell/lib), so it imports
// only node: built-ins and the files copied with it; everything else (scanner.js, probe.js) loads via import().
//
//   node src/cli.js scan <github-url | path> [--diff <base>..<head>] [--fail-on high|medium|info | --fail-on-config]
//                                            [--format table|json|github] [--json] [--endpoints] [--cbom <file>]
//   node src/cli.js check <host> [port]
//   node src/cli.js guard install
//
// Exit codes: 0 = nothing blocking, 1 = blocked (or site not safe), 2 = Latticewell itself failed.
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import { RULES } from './rules.js';
import { scanDirectory, scanDiff, computeScore, loadConfig, blockingFindings, parseRange, SEV_RANK } from './scanner-core.js';

const USAGE = `Usage:
  node src/cli.js scan <github-url | path> [--diff <base>..<head>] [--fail-on high|medium|info | --fail-on-config] [--format table|json|github]
                                           [--endpoints] [--cbom <file>]
  node src/cli.js check <host> [port]
  node src/cli.js guard install`;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = code => s => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = paint('31'), yellow = paint('33'), green = paint('32'), dim = paint('2'), bold = paint('1');
const sevColor = { high: red, medium: yellow, info: dim };
const masked = new Set(RULES.filter(r => r.mask).map(r => r.id));

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { _: [], format: 'table' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new UsageError(`${a} needs a value`);
      return argv[++i];
    };
    if (a === '--diff') opts.diff = value();
    else if (a === '--fail-on') opts.failOn = value();
    else if (a === '--fail-on-config') opts.failOnConfig = true;
    else if (a === '--format') opts.format = value();
    else if (a === '--json') opts.format = 'json';
    else if (a === '--endpoints') opts.endpoints = true;
    else if (a === '--cbom') opts.cbom = value();
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (a.startsWith('--')) throw new UsageError(`Unknown option ${a}`);
    else opts._.push(a);
  }
  if (!['table', 'json', 'github'].includes(opts.format)) throw new UsageError(`--format must be table, json or github`);
  if (opts.diff && (opts.endpoints || opts.cbom)) throw new UsageError('--endpoints and --cbom need a full scan, not --diff');
  if (opts.failOn && !SEV_RANK[opts.failOn]) throw new UsageError(`--fail-on must be high, medium or info`);
  return opts;
}

/** import('./name.js'), or null if that file isn't there (e.g. in a copied .latticewell/lib). */
async function optionalImport(name) {
  try {
    return await import(`./${name}.js`);
  } catch (err) {
    if (err.code === 'ERR_MODULE_NOT_FOUND' && err.message.includes(`${name}.js`)) return null;
    throw err;
  }
}

// ---------- scan ----------

async function scan(opts) {
  const target = opts._[1];
  if (!target) throw new UsageError('scan needs a GitHub URL or a folder');

  let result;
  let diffMode = false;
  let dir = null;
  if (/^https?:\/\//.test(target)) {
    if (opts.diff) throw new UsageError('--diff works on a local folder, not a URL');
    const scanner = await optionalImport('scanner');
    if (!scanner) throw new Error('Scanning a URL needs src/scanner.js; scan a local folder instead');
    result = await scanner.scanRepo(target);
  } else {
    dir = path.resolve(target);
    const started = Date.now();
    let scanned;
    if (opts.diff && !/^0+$/.test(parseRange(opts.diff).base)) { // all zeros = new branch in CI: scan everything
      diffMode = true;
      scanned = await scanDiff(dir, opts.diff);
    } else {
      scanned = await scanDirectory(dir);
    }
    result = { source: 'local', path: dir, durationMs: Date.now() - started, ...scanned, ...computeScore(scanned.findings) };
  }

  let config = null;
  if (opts.failOnConfig) config = await loadConfig(dir ?? process.cwd());
  else if (opts.failOn) config = { failOn: opts.failOn, ignore: [] };
  const blocking = config ? blockingFindings(result.findings, config) : [];
  const endpointResults = opts.endpoints ? await checkEndpoints(result.endpoints ?? []) : [];

  if (opts.format === 'json') console.log(JSON.stringify({ ...result, endpointResults, blocking: blocking.map(f => f.id) }, null, 2));
  else if (opts.format === 'github') printGithub(result, blocking, diffMode);
  else {
    printTable(result, blocking, config, diffMode);
    if (!diffMode) printEndpoints(result.endpoints ?? [], endpointResults, opts.endpoints);
  }
  if (opts.cbom) {
    const cbom = await optionalImport('cbom');
    if (!cbom) throw new Error('--cbom needs src/cbom.js');
    await fs.writeFile(opts.cbom, JSON.stringify(cbom.buildCbom(result, endpointResults), null, 2) + '\n');
    if (opts.format === 'table') console.log(dim(`CBOM (CycloneDX 1.6) written to ${opts.cbom}`));
  }
  return blocking.length ? 1 : 0;
}

/** Quick live check of every encrypted endpoint, 8 at a time. */
async function checkEndpoints(endpoints) {
  const probe = await optionalImport('probe');
  if (!probe) throw new Error('--endpoints needs src/probe.js');
  const targets = endpoints.filter(e => e.encrypted);
  const results = [];
  let next = 0;
  const worker = async () => {
    while (next < targets.length) {
      const e = targets[next++];
      results.push(await probe.checkSite(e.host, e.port, { details: false }).catch(err => (
        { host: e.host, port: e.port, verdict: 'unreachable', negotiatedGroup: null, tlsVersion: null, error: err.code ?? 'ERROR' })));
    }
  };
  await Promise.all(Array.from({ length: Math.min(8, targets.length) }, worker));
  return results;
}

function printEndpoints(endpoints, results, checked) {
  if (!endpoints.length) return;
  const byKey = new Map(results.map(r => [`${r.host}:${r.port}`, r]));
  console.log(bold(`Endpoints the code talks to (${endpoints.length})`) + (checked ? '' : dim('   add --endpoints to live-check them')));
  for (const e of endpoints) {
    const r = byKey.get(`${e.host}:${e.port}`);
    const verdict = !e.encrypted ? red('Unencrypted') : !r ? dim('Not checked')
      : { safe: green('Safe'), not_safe: red('Not safe'), unreachable: yellow('Unreachable') }[r.verdict];
    const where = e.locations[0] ? `${e.locations[0].file}:${e.locations[0].line}` : '';
    console.log(`  ${(e.host + ':' + e.port).padEnd(40)} ${verdict.padEnd(color ? 20 : 11)} ${dim((r?.negotiatedGroup ?? '').padEnd(16))} ${dim(e.vendor ?? 'own/unknown')}  ${dim(where)}`);
  }
  console.log('');
}

function printFinding(f) {
  const sev = sevColor[f.severity](f.severity.toUpperCase().padEnd(6));
  console.log(`  ${sev} ${f.ruleId}  ${bold(`${f.file}:${f.line}`)}   ${f.title}${f.ignored ? dim(`  (ignored: ${f.ignored})`) : ''}`);
  if (!masked.has(f.ruleId)) console.log(`         ${dim(f.snippet)}`);
  console.log(`         Fix: ${f.hint}${f.fixable ? green('  [auto-fix]') : ''}`);
}

function commentFor(file) {
  const name = path.basename(file);
  if (/\.(py|rb|sh|ya?ml|tf|conf|cfg|toml)$/.test(name) || /^(Dockerfile|sshd?_config)/i.test(name)) return '#';
  if (/\.(xml|plist|html)$/.test(name)) return '<!--';
  return '//';
}

function printTable(result, blocking, config, diffMode) {
  const { findings } = result;
  if (!diffMode) {
    const g = result.score >= 80 ? green : result.score >= 50 ? yellow : red;
    console.log(`${bold('Latticewell')}  ${result.repoUrl ?? result.path}`);
    console.log(`Score ${g(bold(String(result.score)))} / 100  ${g(result.grade)}   ` +
      `high ${result.counts.high} · medium ${result.counts.medium} · info ${result.counts.info}   ` +
      dim(`${result.filesScanned} files, ${result.durationMs} ms`));
    console.log('');
    for (const f of findings) printFinding(f);
    if (!findings.length) console.log(green('  No quantum-vulnerable crypto found by these rules.'));
    console.log('');
  }

  if (blocking.length) {
    const what = diffMode ? 'this push adds' : 'this code has';
    const n = blocking.length;
    console.log(red(bold(`✖ Latticewell: ${what} ${n} quantum-vulnerable crypto use${n === 1 ? '' : 's'}`)));
    console.log('');
    if (diffMode) for (const f of blocking) printFinding(f);
    const f = blocking[0];
    const c = commentFor(f.file);
    console.log('');
    console.log(`${diffMode ? 'Push blocked' : 'Blocked'}. Fix these lines, or, if the use is intentional, add on the line above:`);
    console.log(`  ${c} latticewell-ignore ${f.ruleId}: <why>${c === '<!--' ? ' -->' : ''}`);
  } else if (diffMode) {
    const others = findings.filter(f => !blocking.includes(f));
    if (others.length) {
      console.log(yellow(`Latticewell: ${others.length} finding${others.length === 1 ? '' : 's'} below "${config?.failOn ?? 'high'}" or ignored (not blocking):`));
      for (const f of others) printFinding(f);
    }
    console.log(green(`✔ Latticewell: no new quantum-vulnerable crypto${config ? ' at or above ' + config.failOn : ''}.`));
  }
}

// GitHub Actions workflow commands: https://docs.github.com/actions/reference/workflow-commands-for-github-actions
const escData = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = s => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

function printGithub(result, blocking, diffMode) {
  for (const f of result.findings) {
    const level = blocking.includes(f) ? 'error' : 'warning';
    console.log(`::${level} file=${escProp(f.file)},line=${f.line},title=${escProp(`${f.ruleId} ${f.title}`)}::${escData(f.hint)}`);
  }
  const scope = diffMode ? 'new lines' : 'repo';
  console.log(blocking.length
    ? `Latticewell: ${blocking.length} blocking quantum-vulnerable crypto use(s) in the ${scope}.`
    : `Latticewell: nothing blocking in the ${scope}.`);
}

// ---------- check ----------

async function check(opts) {
  const host = opts._[1];
  if (!host) throw new UsageError('check needs a host');
  const probe = await optionalImport('probe');
  if (!probe) throw new Error('The live check needs src/probe.js');
  const r = await probe.checkSite(host, opts._[2] ? Number(opts._[2]) : 443);
  if (opts.format === 'json') console.log(JSON.stringify(r, null, 2));
  else {
    const label = { safe: green('Safe'), not_safe: red('Not safe'), unreachable: yellow('Unreachable') }[r.verdict] ?? r.verdict;
    console.log(`${r.host}:${r.port}  ${bold(label)}  ${r.negotiatedGroup ?? ''} ${r.tlsVersion ?? ''} ${r.error ? dim(r.error) : ''}`.trimEnd());
  }
  return r.verdict === 'safe' ? 0 : 1;
}

// ---------- guard ----------

const run = promisify(execFile);

async function guard(opts) {
  if (opts._[1] !== 'install') throw new UsageError('Use: guard install');
  const dir = process.cwd();
  const mod = await optionalImport('guard');
  if (mod?.installHook) { await mod.installHook(dir); return 0; }
  // Fallback when guard.js isn't present: the same two steps GUARD.md describes.
  const hook = path.join(dir, '.latticewell', 'hooks', 'pre-push');
  await fs.access(hook).catch(() => { throw new Error(`No hook at ${hook}. Merge the "Protect this repo" PR first.`); });
  await fs.chmod(hook, 0o755);
  await run('git', ['config', 'core.hooksPath', '.latticewell/hooks'], { cwd: dir, timeout: 5_000 });
  console.log(green('✔ Latticewell guard installed: pushes that add quantum-vulnerable crypto are blocked.'));
  return 0;
}

// ---------- main ----------

async function main(argv) {
  const opts = parseArgs(argv);
  const cmd = opts._[0];
  if (opts.help || !cmd) { console.log(USAGE); return cmd || opts.help ? 0 : 2; }
  if (cmd === 'scan') return scan(opts);
  if (cmd === 'check') return check(opts);
  if (cmd === 'guard') return guard(opts);
  throw new UsageError(`Unknown command "${cmd}"`);
}

main(process.argv.slice(2)).then(
  code => { process.exitCode = code; },
  err => {
    console.error(`Latticewell could not run: ${err.message}`);
    if (err instanceof UsageError) console.error(USAGE);
    process.exitCode = 2;
  },
);
