#!/usr/bin/env node
// N1-N4 in 3 network namespaces + tc netem on ONE host (zero cost).
// Needs root (sudo) for ip netns/tc; designed for ubuntu-latest.
// Usage: sudo node scripts/netns-netem.mjs [--full] [--out file]
// Default durations are CI-scaled; --full uses the registered
// 3/10/10min + 45s partition profile. Cleanup always runs.
// Prints {manifest, gate}; exit 0 pass-with-restrictions, 1 blocked.
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { NETNS_PROFILES, buildNetnsManifest } from '../src/netns-netem.js';
import { validateEvidenceManifest } from '../src/evidence-manifest.js';

const full = process.argv.includes('--full');
const outIdx = process.argv.indexOf('--out');
const out = outIdx >= 0 ? process.argv[outIdx + 1] : null;
const FRAGMENTS = 24, PORT = 4711;
const sh = (cmd, args, opts = {}) => execFileSync(cmd, args,
  { encoding: 'utf8', ...opts });
const trySh = (cmd, args) => { try {
  return sh(cmd, args, { stdio: ['ignore', 'pipe', 'ignore'] }); }
  catch { return ''; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ns = (i) => `zion${i}`;
const ip = (i) => `10.99.0.${i}`;
const inNs = (i, args) => sh('ip', ['netns', 'exec', ns(i), ...args]);
const nodeInNs = (i, args) => JSON.parse(
  inNs(i, [process.execPath, 'scripts/netns-node.mjs', ...args])
    .trim().split('\n').pop());

function precheck() {
  if (process.getuid?.() !== 0)
    throw new Error('needs root: sudo node scripts/netns-netem.mjs');
  trySh('modprobe', ['sch_netem']);
  sh('ip', ['netns', 'list']); sh('tc', ['-V']);
}
function setup() {
  for (let i = 1; i <= 3; i++) {
    trySh('ip', ['netns', 'del', ns(i)]);
    sh('ip', ['netns', 'add', ns(i)]);
  }
  trySh('ip', ['link', 'del', 'zbr0']);
  sh('ip', ['link', 'add', 'zbr0', 'type', 'bridge']);
  sh('ip', ['link', 'set', 'zbr0', 'up']);
  for (let i = 1; i <= 3; i++) {
    sh('ip', ['link', 'add', `veth${i}`, 'type', 'veth',
      'peer', 'name', `veth${i}b`]);
    sh('ip', ['link', 'set', `veth${i}`, 'netns', ns(i)]);
    sh('ip', ['link', 'set', `veth${i}b`, 'master', 'zbr0']);
    sh('ip', ['link', 'set', `veth${i}b`, 'up']);
    inNs(i, ['ip', 'addr', 'add', `${ip(i)}/24`, 'dev', `veth${i}`]);
    inNs(i, ['ip', 'link', 'set', `veth${i}`, 'up']);
    inNs(i, ['ip', 'link', 'set', 'lo', 'up']);
  }
}
function cleanup(servers) {
  for (const s of servers) { try { s.kill('SIGKILL'); } catch {} }
  for (let i = 1; i <= 3; i++) {
    trySh('ip', ['netns', 'del', ns(i)]);
    trySh('ip', ['link', 'del', `veth${i}b`]);
  }
  trySh('ip', ['link', 'del', 'zbr0']);
}
function applyNetem(profile) {
  for (let i = 1; i <= 3; i++) {
    if (!profile.netem || profile.id === 'N4')
      trySh('ip', ['netns', 'exec', ns(i), 'tc', 'qdisc', 'del',
        'dev', `veth${i}`, 'root']);
    else inNs(i, ['tc', 'qdisc', 'replace', 'dev', `veth${i}`,
      'root', 'netem', ...profile.netem.split(' ')]);
  }
}
// Send fragments 1->2, 2->3, 3->1 and verify each peer holds all.
function stageRun(tag) {
  let probesOk = 0, probesTotal = 0, held = 0, corruptedBytes = 0;
  for (const [from, to] of [[1, 2], [2, 3], [3, 1]]) {
    const r = nodeInNs(from, ['send', ip(to), PORT, FRAGMENTS, `${tag}-${to}`]);
    probesOk += r.probesOk; probesTotal += r.probesTotal;
    const v = nodeInNs(from, ['verify', ip(to), PORT, FRAGMENTS, `${tag}-${to}`]);
    held += v.held; corruptedBytes += v.corruptedBytes;
  }
  return { probesOk, probesTotal, fragmentsRecovered: held,
    fragmentsTotal: FRAGMENTS * 3, corruptedBytes };
}

const servers = [];
try {
  precheck(); setup();
  for (let i = 1; i <= 3; i++)
    servers.push(spawn('ip', ['netns', 'exec', ns(i), process.execPath,
      'scripts/netns-node.mjs', 'serve', String(PORT)],
      { stdio: 'ignore' }));
  await sleep(1500);
  const stages = [];
  for (const p of NETNS_PROFILES) {
    const seconds = full ? p.fullSeconds : p.ciSeconds;
    const started = Date.now();
    if (p.id === 'N4') {
      // Partition node 3, observe failure, restore, recover 100%.
      inNs(3, ['tc', 'qdisc', 'replace', 'dev', 'veth3', 'root',
        'netem', 'loss', '100%']);
      let partitionObserved = false;
      try { nodeInNs(2, ['verify', ip(3), PORT, 1, 'n4-probe']); }
      catch { partitionObserved = true; }
      if (!partitionObserved) {
        const v = nodeInNs(2, ['verify', ip(3), PORT, 1, 'n4-probe']);
        partitionObserved = v.ok === false;
      }
      await sleep(Math.min(seconds, 45) * 1000);
      inNs(3, ['tc', 'qdisc', 'replace', 'dev', 'veth3', 'root',
        'netem', 'delay', '120ms', '30ms', 'loss', '1%']);
      const r = stageRun('n4');
      stages.push({ id: p.id, seconds, partitionObserved, ...r });
    } else {
      applyNetem(p);
      const r = stageRun(p.id.toLowerCase());
      const remain = seconds * 1000 - (Date.now() - started);
      if (remain > 0) await sleep(Math.min(remain, full ? remain : 2000));
      stages.push({ id: p.id, seconds, ...r });
    }
    console.error(`${p.id} done`, JSON.stringify(stages.at(-1)));
  }
  const commitSha = sh('git', ['rev-parse', 'HEAD']).trim();
  const dirty = sh('git', ['status', '--porcelain']).trim() !== '';
  const hash = createHash('sha256');
  for (const f of ['src/netns-netem.js', 'src/evidence-manifest.js',
    'scripts/netns-netem.mjs', 'scripts/netns-node.mjs', 'package.json'])
    hash.update(f).update(readFileSync(f));
  const result = buildNetnsManifest({ runId:
    `netns-netem-${new Date().toISOString().slice(0, 10)}`,
    commitSha, inputsSha256: hash.digest('hex'), dirty, stages,
    mode: full ? 'full' : 'ci-scaled' });
  result.validation = validateEvidenceManifest(result.manifest);
  const body = JSON.stringify(result, null, 2);
  if (out) writeFileSync(out, body);
  console.log(body);
  process.exitCode = result.gate.verdict === 'blocked' ||
    result.validation.verdict === 'blocked' ? 1 : 0;
} catch (e) {
  console.error(`netns-netem failed: ${e?.message ?? e}`);
  process.exitCode = 2;
} finally { cleanup(servers); }
