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
