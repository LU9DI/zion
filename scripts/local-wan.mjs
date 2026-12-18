#!/usr/bin/env node
// Local WAN run (docs/local-wan.md): multi-node loopback probes with
// simulated impairment, zero cost, verdict only from
// evidence_manifest/v1. Prints { manifest, gate } JSON; exit 0 when
// the gate is pass/pass-with-restrictions (local runs can only reach
// the latter), 1 when blocked, 2 on bad arguments. Binds/dials
// 127.0.0.1 only; contracts/spends/deploys nothing.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runLocalWan } from '../src/local-wan.js';

const args = process.argv.slice(2);
const opts = {};
for (let i = 0; i < args.length; i++) {
  const m = /^--(nodes|probes-per-link|seed|commit-sha|run-id)=(.+)$/
    .exec(args[i]);
  if (!m) { console.error(`unknown argument: ${args[i]}`); process.exit(2); }
  const [, name, value] = m;
  if (name === 'commit-sha') opts.commitSha = value;
  else if (name === 'run-id') opts.runId = value;
  else {
    const n = Number(value);
    if (!Number.isInteger(n)) {
      console.error(`--${name} must be an integer`); process.exit(2);
    }
    if (name === 'nodes') opts.nodes = n;
    else if (name === 'probes-per-link') opts.probesPerLink = n;
    else opts.impairment = { seed: n };
  }
}
if (!opts.commitSha) {
  try {
    opts.commitSha = execFileSync('git', ['rev-parse', 'HEAD'],
      { encoding: 'utf8' }).trim();
  } catch {
    console.error('commitSha unknown: pass --commit-sha=<40 hex>');
    process.exit(2);
  }
}
try {
  const dirty = execFileSync('git', ['status', '--porcelain'],
    { encoding: 'utf8' }).trim() !== '';
  const hash = createHash('sha256');
  for (const f of ['src/local-wan.js','src/evidence-manifest.js',
    'scripts/local-wan.mjs','package.json'])
    hash.update(f).update(readFileSync(new URL(`../${f}`, import.meta.url)));
  opts.provenance = { dirty, inputsSha256: hash.digest('hex') };
} catch { console.error('provenance unavailable'); process.exit(2); }
opts.runId ??= `local-wan-${new Date().toISOString().slice(0, 10)}`;
try {
  const { manifest, gate } = await runLocalWan(opts);
  console.log(JSON.stringify({ manifest, gate }, null, 2));
  process.exit(gate.verdict === 'blocked' ? 1 : 0);
} catch (error) {
  console.error(`local-wan failed: ${error?.message ?? error}`);
  process.exit(2);
}
