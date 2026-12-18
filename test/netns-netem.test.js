import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NETNS_PROFILES, judgeNetnsRun, buildNetnsManifest }
  from '../src/netns-netem.js';

const good = () => NETNS_PROFILES.map((p) => ({ id: p.id,
  probesOk: 72, probesTotal: 72, fragmentsRecovered: 72,
  fragmentsTotal: 72, corruptedBytes: 0,
  ...(p.id === 'N4' ? { partitionObserved: true } : {}) }));

test('profiles are the registered N1-N4', () => {
  assert.deepEqual(NETNS_PROFILES.map((p) => p.id),
    ['N1', 'N2', 'N3', 'N4']);
  assert.match(NETNS_PROFILES[1].netem, /delay 120ms 30ms loss 1%/);
  assert.match(NETNS_PROFILES[2].netem, /loss 5% duplicate 1% reorder 2%/);
});
test('clean run passes only with restrictions', () => {
  const g = judgeNetnsRun(good());
  assert.equal(g.verdict, 'pass-with-restrictions');
  assert.ok(g.restrictions.length >= 2);
});
test('corruption, incomplete recovery, missing stage block', () => {
  for (const mutate of [
    (s) => { s[1].corruptedBytes = 1; },
    (s) => { s[3].fragmentsRecovered = 71; },
    (s) => { s.splice(0, 1); },
    (s) => { s[3].partitionObserved = false; },
    (s) => { s[2].probesOk = 60; },
  ]) { const s = good(); mutate(s);
    assert.equal(judgeNetnsRun(s).verdict, 'blocked'); }
});
test('manifest is evidence_manifest/v1 zero cost, fail-closed provenance', () => {
  const { manifest, gate } = buildNetnsManifest({ runId: 't',
    commitSha: 'a'.repeat(40), inputsSha256: 'b'.repeat(64),
    dirty: false, stages: good(), mode: 'ci-scaled' });
  assert.equal(manifest.schema, 'evidence_manifest/v1');
  assert.equal(manifest.cost.actualCostUsd, 0);
  assert.equal(manifest.config.externalWanProven, false);
  assert.equal(gate.verdict, 'pass-with-restrictions');
  assert.throws(() => buildNetnsManifest({ runId: 't',
    commitSha: 'a'.repeat(40), inputsSha256: 'b'.repeat(64),
    dirty: true, stages: good() }));
});

import { validateEvidenceManifest } from '../src/evidence-manifest.js';
const stages = () => NETNS_PROFILES.map((p) => ({ id: p.id,
  seconds: p.ciSeconds, probesOk: 72, probesTotal: 72,
  fragmentsRecovered: 72, fragmentsTotal: 72, corruptedBytes: 0,
  ...(p.id === 'N4' ? { partitionObserved: true } : {}) }));
const built = () => buildNetnsManifest({ runId: 'netns-test',
  commitSha: 'a'.repeat(40), inputsSha256: 'b'.repeat(64),
  dirty: false, stages: stages(), mode: 'ci-scaled' }).manifest;
test('built manifest validates via evidence_manifest/v1 porteira', () => {
  const r = validateEvidenceManifest(built());
  assert.equal(r.verdict, 'pass-with-restrictions', r.errors.join(';'));
  assert.equal(r.summary.corruptedBytes, 0);
  assert.equal(r.summary.fragmentRecoveryShare, 1);
  assert.equal(r.summary.actualCostUsd, 0);
  assert.equal(r.summary.licenseSpdx, null);
  assert.equal(r.summary.externalWanProven, false);
  assert.ok(r.restrictions.length >= 2);
});
test('tampered hash, ledger, cost, profile or license blocks', () => {
  for (const mut of [
    (m) => { m.artifacts[1].sha256 = 'c'.repeat(64); },
    (m) => { m.ledger[0].corruptedBytes = 1; },
    (m) => { m.metrics.stages[3].fragmentsRecovered = 71; },
    (m) => { m.cost.actualCostUsd = 1; },
    (m) => { m.config.profiles[1].netem = 'delay 1ms'; },
    (m) => { m.config.externalWanProven = true; },
    (m) => { m.licenseSpdx = 'AGPL-3.0-only'; },
    (m) => { m.ledger[3].partitionObserved = false; },
    (m) => { m.commitSha = 'abc'; },
  ]) { const m = built(); mut(m);
    assert.equal(validateEvidenceManifest(m).verdict, 'blocked'); }
});
import { readFileSync } from 'node:fs';
test('consolidated N1-N4 record binds SHA/hashes, zero cost, license null', () => {
  const d = JSON.parse(readFileSync(
    new URL('../docs/evidence-manifest-n1-n4-consolidated.json', import.meta.url)));
  assert.equal(d.verdict, 'pass-with-restrictions');
  assert.match(d.source.mergeSha, /^[0-9a-f]{40}$/);
  assert.match(d.boundInputs.inputsSha256, /^[0-9a-f]{64}$/);
  assert.ok(d.boundInputs.files.every((f) =>
    /^[0-9a-f]{64}$/.test(f.sha256) && f.bytes > 0));
  assert.equal(d.metrics.corruptedBytes, 0);
  assert.equal(d.metrics.fragmentRecoveryAfterN4, 1);
  assert.equal(d.cost.budgetCapUsd, 0);
  assert.equal(d.licenseSpdx, null);
});
