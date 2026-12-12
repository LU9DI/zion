import test from 'node:test';
import assert from 'node:assert/strict';
import { AdmissionRolloutPolicy } from '../src/admission-rollout-policy.js';

test('pilot and cohort enforce stage-specific peer caps', () => {
  const policy = new AdmissionRolloutPolicy({ stage: 'pilot' });
  assert.equal(policy.evaluate({ activePeers: 24 }).allowed, true);
  assert.equal(policy.evaluate({ activePeers: 25 }).reason, 'rollout-stage-cap-reached');
  policy.setStage('cohort');
  assert.equal(policy.evaluate({ activePeers: 99 }).allowed, true);
  assert.equal(policy.evaluate({ activePeers: 100 }).allowed, false);
});

test('paused rollout fails closed and invalid stages are rejected', () => {
  const policy = new AdmissionRolloutPolicy({ stage: 'paused' });
  assert.equal(policy.evaluate({ activePeers: 0 }).reason, 'rollout-paused');
  assert.throws(() => policy.setStage('unbounded'), /Unknown admission rollout stage/);
});

test('invalid capacity and caps fail closed', () => {
  const policy = new AdmissionRolloutPolicy();
  assert.equal(policy.evaluate(null).reason, 'capacity-unavailable');
  assert.throws(() => new AdmissionRolloutPolicy({ caps: { paused: 0, pilot: -1, cohort: 100, scale: 500 } }), /valid non-negative integer cap/);
});

test('rollout caps have ceilings, paused is zero, and stages are non-decreasing', () => {
  assert.throws(() => new AdmissionRolloutPolicy({ caps: { paused: 0, pilot: 25, cohort: 100, scale: 1_000_001 } }), /valid non-negative integer cap/);
  assert.throws(() => new AdmissionRolloutPolicy({ caps: { paused: 10, pilot: 25, cohort: 100, scale: 500 } }), /valid non-negative integer cap/);
  assert.throws(() => new AdmissionRolloutPolicy({ caps: { paused: 0, pilot: 100, cohort: 25, scale: 500 } }), /non-decreasing/);
  assert.throws(() => new AdmissionRolloutPolicy({ caps: { paused: 0, pilot: 25, cohort: 500, scale: 100 } }), /non-decreasing/);
  const equal = new AdmissionRolloutPolicy({ stage: 'scale', caps: { paused: 0, pilot: 50, cohort: 50, scale: 50 } });
  assert.equal(equal.evaluate({ activePeers: 49 }).allowed, true);
  assert.equal(equal.evaluate({ activePeers: 50 }).allowed, false);
});
