import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { buildZeroCostManifest } from '../src/canary-zero-cost.js';
import { aggregateCanaryManifests } from '../src/canary-manifest-aggregator.js';

const H = 3600000;
// Mirror scripts/canary-zero-cost-node.mjs manifest emission exactly:
// claim is stamped into metrics, then evaluation/verdict are rebuilt.
function manifest({ runId, startMs, hours = 5, metrics = {} }) {
  const mid = startMs + (hours * H) / 2;
  const sessions = [
    { startMs, endMs: mid },
    { startMs: mid + 5000, endMs: startMs + hours * H },
  ];
  const m = {
    costBrl: 0, cardUsed: false, cloudAccountCreated: false,
    distinctAsns: 2, expectedDistinctAsns: 2, corruptedBytes: 0,
    fragmentsSent: 100, fragmentsRecovered: 100,
    dropOrIpChangeDrills: 1, dropOrIpChangeRecovered: 1,
    unauthenticatedAdmitted: 0, trafficBytes: 1_000_000,
    trafficCapBytes: 500_000_000, hubSpokeDeclared: true,
    renderExistingWorkspace: true, newAccountCreated: false,
    ...metrics, sessions,
  };
  const built = buildZeroCostManifest({ runId, commitSha: 'de0342d', metrics: m, sessions });
  built.metrics.claim = built.hours.claim;
  built.evaluation = buildZeroCostManifest({
    runId, commitSha: 'de0342d', metrics: built.metrics, sessions,
  }).evaluation;
  built.verdict = built.evaluation.verdict;
  return built;
}
const windowPair = (i, metricsA = {}, metricsB = {}) => [
  manifest({ runId: `cloud-${1000 + i}`, startMs: i * 6 * H, metrics: metricsA }),
  manifest({
    runId: `cloud-${1000 + i}`, startMs: i * 6 * H,
    metrics: { fragmentsSent: 98, fragmentsRecovered: 98, trafficBytes: 900_000, ...metricsB },
  }),
];

test('15 windows x 2 peers: union hours, never continuous, ceiling restricted', () => {
  const all = Array.from({ length: 15 }, (_, i) => windowPair(i)).flat();
  const agg = aggregateCanaryManifests(all);
  assert.equal(agg.valid, true);
  assert.equal(agg.verdict, 'pass-with-restrictions'); // never plain pass
  assert.equal(agg.pass, true);
  assert.equal(agg.claim, '72h-accumulated-in-windows-not-continuous');
  assert.equal(agg.totals.windows, 15);
  assert.equal(agg.totals.manifests, 30);
  // Union: 15 x (5h - 5s drill hole); peers do not double-count.
  assert.equal(agg.totals.accumulatedHours, Math.round(15 * (5 - 5 / 3600) * 10000) / 10000);
  assert.ok(agg.totals.sumManifestHours > agg.totals.accumulatedHours * 1.9);
  assert.equal(agg.totals.longestContinuousHours, 2.5);
  assert.equal(agg.totals.gaps, 29);
  assert.equal(agg.totals.largestGapHours, 1);
  assert.equal(agg.totals.corruptedBytes, 0);
  assert.equal(agg.totals.fragmentsSent, 15 * 198);
  assert.equal(agg.totals.fragmentsRecovered, 15 * 198);
  assert.equal(agg.totals.dropOrIpChangeDrills, 30);
  assert.equal(agg.totals.dropOrIpChangeRecovered, 30);
  assert.equal(agg.totals.trafficBytes, 15 * 1_900_000);
  assert.equal(agg.totals.costBrl, 0);
  assert.equal(agg.totals.distinctAsns, 2);
});

test('below 72h with green gates is in-progress, not a pass', () => {
  const agg = aggregateCanaryManifests(windowPair(0));
  assert.equal(agg.verdict, 'in-progress-below-72h');
  assert.equal(agg.pass, false);
  assert.deepEqual(agg.failed, ['accumulated72h']);
  assert.equal(agg.claim, 'below-72h');
});

test('invalid manifest poisons the aggregate (fail-closed)', () => {
  const good = windowPair(0);
  const tampered = structuredClone(good[0]);
  tampered.hours.accumulatedHours = 72; // inflated claim, does not recompute
  tampered.hours.claim = '72h-accumulated-in-windows-not-continuous';
  const agg = aggregateCanaryManifests([...good, tampered]);
  assert.equal(agg.valid, false);
  assert.equal(agg.verdict, 'fail');
  assert.equal(agg.pass, false);
  assert.ok(agg.invalid[0].errors.includes('hours-inconsistent'));
  for (const bad of [null, 42, {}, { schema: 'evidence_manifest/v1' }]) {
    const a = aggregateCanaryManifests([bad]);
    assert.equal(a.valid, false);
    assert.equal(a.verdict, 'fail');
  }
  assert.equal(aggregateCanaryManifests([]).verdict, 'fail');
  assert.equal(aggregateCanaryManifests(undefined).verdict, 'fail');
});

test('overlapping sessions and over-long session are invalid', () => {
  const m = manifest({ runId: 'cloud-1', startMs: 0 });
  const overlap = structuredClone(m);
  overlap.metrics.sessions[1].startMs = overlap.metrics.sessions[0].endMs - 1;
  assert.equal(aggregateCanaryManifests([overlap]).valid, false);
  const long = manifest({ runId: 'cloud-2', startMs: 0, hours: 6 });
  const agg = aggregateCanaryManifests([long]);
  assert.equal(agg.valid, false);
  assert.ok(agg.invalid[0].errors.includes('sessions-total-too-long'));
});

test('gate failures: corrupted, recovery, drills, cost, 3-ASN, traffic sum', () => {
  const cases = [
    [{ corruptedBytes: 32 }, 'corruptedBytesZero'],
    [{ fragmentsRecovered: 99 }, 'fragmentRecovery100'],
    [{ dropOrIpChangeRecovered: 0 }, 'drillRecovery100'],
    [{ costBrl: 1 }, 'zeroCost'],
    [{ distinctAsns: 3, expectedDistinctAsns: 3 }, 'distinctAsns2Ceiling'],
    [{ unauthenticatedAdmitted: 1 }, 'unauthenticatedAdmittedZero'],
  ];
  for (const [metrics, check] of cases) {
    const agg = aggregateCanaryManifests(windowPair(0, metrics));
    assert.equal(agg.valid, true, check);
    assert.equal(agg.verdict, 'fail', check);
    assert.ok(agg.failed.includes(check), check);
  }
  // Each manifest under the cap, aggregate over it.
  const heavy = Array.from({ length: 15 }, (_, i) => windowPair(i,
    { trafficBytes: 20_000_000 }, { trafficBytes: 20_000_000 })).flat();
  const agg = aggregateCanaryManifests(heavy);
  assert.equal(agg.totals.trafficBytes, 600_000_000);
  assert.ok(agg.failed.includes('trafficWithinHardCap'));
  assert.equal(agg.verdict, 'fail');
});

test('exact duplicate manifest is ignored, not double-counted', () => {
  const pair = windowPair(0);
  const agg = aggregateCanaryManifests([...pair, structuredClone(pair[0])]);
  assert.equal(agg.totals.duplicatesIgnored, 1);
  assert.equal(agg.totals.manifests, 2);
  assert.equal(agg.totals.trafficBytes, 1_900_000);
  assert.equal(agg.verdict, 'in-progress-below-72h');
});

test('CLI: exit 0 in-progress, 2 on unreadable/invalid file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-agg-'));
  const pair = windowPair(0);
  const files = pair.map((m, i) => {
    const f = path.join(dir, `evidence-manifest-${i}.json`);
    fs.writeFileSync(f, JSON.stringify(m));
    return f;
  });
  const cli = new URL('../scripts/canary-aggregate-manifests.mjs', import.meta.url).pathname;
  const ok = spawnSync(process.execPath, [cli, ...files], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).verdict, 'in-progress-below-72h');
  const broken = path.join(dir, 'broken.json');
  fs.writeFileSync(broken, '{not json');
  const bad = spawnSync(process.execPath, [cli, ...files, broken], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.equal(JSON.parse(bad.stdout).valid, false);
  const none = spawnSync(process.execPath, [cli], { encoding: 'utf8' });
  assert.equal(none.status, 2);
});

test('future-dated sessions are invalid: hours cannot be pre-claimed', () => {
  const now = Date.now();
  const future = manifest({ runId: 'cloud-future', startMs: now + H });
  const agg = aggregateCanaryManifests([future], now);
  assert.equal(agg.valid, false);
  assert.equal(agg.verdict, 'fail');
  assert.ok(agg.invalid[0].errors.includes('session-in-future'));
  assert.equal(agg.totals.accumulatedHours, 0);
});
