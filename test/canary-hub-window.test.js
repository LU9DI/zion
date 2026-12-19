import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { aggregateCanaryManifests } from '../src/canary-manifest-aggregator.js';

// Regression for cloud window 50423157647 (both peers exit 1): a no-peer
// reply is instant, so immediate retries burned all attempts in
// milliseconds while the other peer was still starting / reconnecting
// after the simultaneous drill drop; and the reconnect loop churned
// thousands of zero-length sessions in the window tail, producing
// manifests the aggregator rejects. Local hub + 2 peers, synthetic
// token, peer B deliberately delayed past peer A's first probe.
const TOKEN = 'test-token-0123456789abcdef0123456789';
const root = new URL('..', import.meta.url).pathname;

function run(args, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { env: { ...process.env, ...env } });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('close', (code) => resolve({ code, out }));
  });
}

test('hub window recovers from delayed peer and simultaneous drill', { timeout: 60000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zion-canary-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const hub = spawn(process.execPath, [path.join(root, 'scripts/canary-render-hub.mjs')], {
    env: { ...process.env, ZION_CANARY_TOKEN: TOKEN, PORT: String(port) },
  });
  try {
    await new Promise((r) => setTimeout(r, 500));
    const peer = (role) => run([
      path.join(root, 'scripts/canary-zero-cost-node.mjs'), '--execute',
      `--role=${role}`, `--hub=ws://127.0.0.1:${port}/canary`,
      '--duration-min=0.25', '--interval-ms=1000', '--distinct-asns=2',
      '--run-id=local-regression', '--commit-sha=test',
      `--out=${path.join(dir, `${role}.jsonl`)}`,
      `--manifest-out=${path.join(dir, `${role}.json`)}`,
    ], { ZION_CANARY_TOKEN: TOKEN });
    const aP = peer('node3-actions-a');
    await new Promise((r) => setTimeout(r, 3000)); // B starts late on purpose
    const bP = peer('node3-actions-b');
    const [a, b] = await Promise.all([aP, bP]);
    assert.equal(a.code, 0, a.out.slice(-2000));
    assert.equal(b.code, 0, b.out.slice(-2000));
    const manifests = ['node3-actions-a', 'node3-actions-b']
      .map((role) => JSON.parse(fs.readFileSync(path.join(dir, `${role}.json`), 'utf8')));
    for (const m of manifests) {
      assert.equal(m.verdict, 'pass-with-restrictions');
      assert.equal(m.metrics.corruptedBytes, 0);
      assert.equal(m.metrics.fragmentsRecovered, m.metrics.fragmentsSent);
      assert.ok(m.metrics.dropOrIpChangeDrills >= 1);
      assert.equal(m.metrics.dropOrIpChangeRecovered, m.metrics.dropOrIpChangeDrills);
      // No tail churn: a 15 s window has a handful of real sessions.
      assert.ok(m.metrics.sessions.length <= 4, `sessions=${m.metrics.sessions.length}`);
      assert.ok(m.metrics.trafficBytes < 100000, `traffic=${m.metrics.trafficBytes}`);
    }
    const aggregate = aggregateCanaryManifests(manifests);
    assert.equal(aggregate.valid, true, JSON.stringify(aggregate.invalid));
    assert.equal(aggregate.verdict, 'in-progress-below-72h');
    assert.ok(aggregate.totals.accumulatedHours > 0);
  } finally {
    hub.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Regression (round 35 audit): hub down the whole window left
// fragmentsSent === fragmentsRecovered === 0 and exited 0 (green CI)
// with verdict fail; and each failed reconnect counted a drill with no
// pending flag, so recovery after a hub cold start was mathematically
// impossible. Exit must follow the verdict; one recoverable drill per
// outage episode.
test('hub down whole window exits nonzero with fail verdict', { timeout: 30000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zion-canary-'));
  try {
    const r = await run([
      path.join(root, 'scripts/canary-zero-cost-node.mjs'), '--execute',
      '--role=node3-actions-a', '--hub=ws://127.0.0.1:9/canary',
      '--duration-min=0.1', '--interval-ms=1000', '--distinct-asns=2',
      '--run-id=hub-down', '--commit-sha=test',
      `--out=${path.join(dir, 'a.jsonl')}`,
      `--manifest-out=${path.join(dir, 'a.json')}`,
    ], { ZION_CANARY_TOKEN: TOKEN });
    assert.notEqual(r.code, 0, r.out.slice(-1000));
    const m = JSON.parse(fs.readFileSync(path.join(dir, 'a.json'), 'utf8'));
    assert.equal(m.verdict, 'fail');
    assert.equal(m.metrics.fragmentsSent, 0);
    assert.equal(m.metrics.dropOrIpChangeDrills, 1); // one episode, not per retry
    assert.equal(m.metrics.dropOrIpChangeRecovered, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('hub cold start: connect-fail drill recovers on later peer-ack', { timeout: 60000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zion-canary-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  let hub = null;
  try {
    const peer = (role) => run([
      path.join(root, 'scripts/canary-zero-cost-node.mjs'), '--execute',
      `--role=${role}`, `--hub=ws://127.0.0.1:${port}/canary`,
      '--duration-min=0.3', '--interval-ms=1000', '--distinct-asns=2',
      '--run-id=hub-cold-start', '--commit-sha=test',
      `--out=${path.join(dir, `${role}.jsonl`)}`,
      `--manifest-out=${path.join(dir, `${role}.json`)}`,
    ], { ZION_CANARY_TOKEN: TOKEN });
    const aP = peer('node3-actions-a');
    const bP = peer('node3-actions-b');
    await new Promise((r) => setTimeout(r, 3500)); // hub starts late on purpose
    hub = spawn(process.execPath, [path.join(root, 'scripts/canary-render-hub.mjs')], {
      env: { ...process.env, ZION_CANARY_TOKEN: TOKEN, PORT: String(port) },
    });
    const [a, b] = await Promise.all([aP, bP]);
    assert.equal(a.code, 0, a.out.slice(-2000));
    assert.equal(b.code, 0, b.out.slice(-2000));
    for (const role of ['node3-actions-a', 'node3-actions-b']) {
      const m = JSON.parse(fs.readFileSync(path.join(dir, `${role}.json`), 'utf8'));
      assert.equal(m.verdict, 'pass-with-restrictions', JSON.stringify(m.evaluation.failed));
      // Cold-start episode + deliberate drill, both recovered.
      assert.ok(m.metrics.dropOrIpChangeDrills >= 2, `drills=${m.metrics.dropOrIpChangeDrills}`);
      assert.equal(m.metrics.dropOrIpChangeRecovered, m.metrics.dropOrIpChangeDrills);
    }
  } finally {
    hub?.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
