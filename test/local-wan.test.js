import test from 'node:test';
import assert from 'node:assert/strict';
import { runLocalWan } from '../src/local-wan.js';
import { validateEvidenceManifest } from '../src/evidence-manifest.js';

const run = () => runLocalWan({ nodes: 3, probesPerLink: 5,
  runId: 'local-wan-test', commitSha: 'f'.repeat(40),
  provenance: { dirty: false, inputsSha256: 'a'.repeat(64) },
  impairment: { baseDelayMs: 5, jitterMs: 2, dropEvery: 7,
    seed: 42, maxAttempts: 3 } });

test('local multi-node loopback run: restricted verdict, never plain pass', async () => {
  const { manifest, gate } = await run();
  assert.equal(gate.verdict, 'pass-with-restrictions',
    gate.errors.join('; '));
  assert.equal(gate.ok, false); // restrictions are not a pass
  assert.ok(gate.restrictions.some((r) => r.includes('external WAN not proven')));
  assert.equal(manifest.config.externalWanProven, false);
  assert.equal(manifest.config.bindHost, '127.0.0.1');
  assert.deepEqual(manifest.cost, { mode: 'zero', budgetCapUsd: 0,
    actualCostUsd: 0, spendApprovedByOperator: false });
  const m = manifest.metrics;
  assert.ok(m.errorRate <= 0.01, `errorRate ${m.errorRate}`);
  assert.ok(m.deliveryShare >= 0.99);
  assert.ok(m.latencyP50Ms <= m.latencyP95Ms &&
    m.latencyP95Ms <= m.latencyP99Ms && m.latencyP99Ms <= 1500);
  assert.ok(m.recoveryMs < 15000 && m.recoveryProbeFailures >= 1);
  assert.equal(m.unauthenticatedAdmitted, 0);
  assert.ok(m.replayRejected >= 1);
  assert.ok(m.simulatedDrops > 0); // impairment actually applied
  assert.equal(Object.values(m.failureClasses).reduce((a,b)=>a+b,0),
    m.probeTotal - m.probeOk);
  assert.equal(m.corruptedBytes, 0);
  assert.equal(m.recoveryComplete, true);
  assert.equal(m.recoveryPeersOk, 2);
  assert.equal(manifest.provenance.dirty, false);
  assert.equal(manifest.provenance.seeds.impairment, 42);
  assert.ok(manifest.provenance.environment.node);
  assert.equal(manifest.ledger[0].probeTotal, 3 * 2 * 5);
  assert.equal(gate.summary.externalWanProven, false);
});

test('forced restrictions survive removal of declared ones', async () => {
  const { manifest } = await run();
  delete manifest.restrictionsDeclared;
  const gate = validateEvidenceManifest(manifest);
  assert.equal(gate.verdict, 'pass-with-restrictions');
  assert.ok(gate.restrictions.length >= 3);
});

test('external claim / non-loopback / paid / loosened threshold blocked', async () => {
  const { manifest } = await run();
  const mutations = [
    (x) => { x.config.externalWanProven = true; },
    (x) => { x.config.scope = 'external-wan'; },
    (x) => { x.config.bindHost = '0.0.0.0'; },
    (x) => { x.cost = { mode: 'paid', budgetCapUsd: 10,
      actualCostUsd: 1, spendApprovedByOperator: true }; },
    (x) => { x.config.thresholds.maxErrorRate = 0.5; },
    (x) => { x.config.nodes = 2; },
    (x) => { x.runKind = 'wan'; },
    (x) => { x.provenance.dirty = true; },
    (x) => { x.metrics.corruptedBytes = 1; },
    (x) => { x.metrics.recoveryComplete = false; },
    (x) => { x.metrics.failureClasses.timeout++; },
  ];
  for (const mut of mutations) {
    const copy = structuredClone(manifest); mut(copy);
    assert.equal(validateEvidenceManifest(copy).verdict, 'blocked');
  }
});

test('metric failure and ledger cherry-picking blocked', async () => {
  const { manifest } = await run();
  const slow = structuredClone(manifest);
  slow.metrics.latencyP99Ms = 99999;
  assert.equal(validateEvidenceManifest(slow).verdict, 'blocked');
  const cherry = structuredClone(manifest);
  cherry.metrics.probeOk -= 1;
  assert.equal(validateEvidenceManifest(cherry).verdict, 'blocked');
  const noDrill = structuredClone(manifest);
  noDrill.metrics.recoveryProbeFailures = 0;
  assert.equal(validateEvidenceManifest(noDrill).verdict, 'blocked');
  const admitted = structuredClone(manifest);
  admitted.metrics.unauthenticatedAdmitted = 1;
  admitted.ledger[1].unauthenticatedAdmitted = 1;
  assert.equal(validateEvidenceManifest(admitted).verdict, 'blocked');
});

test('runner refuses invalid options before opening sockets', async () => {
  await assert.rejects(runLocalWan({ nodes: 2,
    runId: 'x', commitSha: 'f'.repeat(40) }), TypeError);
  await assert.rejects(runLocalWan({ nodes: 3,
    runId: 'x', commitSha: 'abc' }), TypeError);
  assert.equal(validateEvidenceManifest(null).verdict, 'blocked');
  assert.equal(validateEvidenceManifest(
    { schema: 'evidence_manifest/v1', runKind: 'local-wan' }).verdict,
    'blocked');
});
