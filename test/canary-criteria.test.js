// Canary 72h criteria: explicit thresholds, fail-closed on missing
// metrics (docs/canary-72h.md). The live numbers come from the
// testnet3 harness soak; this pins the evaluator itself.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateCanaryCriteria, CANARY_LOCAL_THRESHOLDS }
  from '../src/canary-criteria.js';

const good = {
  controlPlaneAttempts: 108, controlPlaneOk: 108,
  soakEpochs: 72, soakEpochsOk: 72,
  reconnectionsMs: [244, 348, 552],
  unauthenticatedAdmitted: 0,
  churnRecoveredDuringSoak: true,
  revocationEffectiveDuringSoak: true,
};

test('canary criteria pass only when every gate holds', () => {
  const r = evaluateCanaryCriteria(good);
  assert.equal(r.pass, true);
  assert.equal(r.measured.controlPlaneAvailability, 1);
  assert.equal(r.measured.maxReconnectMs, 552);
  assert.equal(CANARY_LOCAL_THRESHOLDS.maxUnauthenticatedAdmitted, 0);
});

test('canary criteria fail closed per gate', () => {
  const cases = [
    [{ controlPlaneOk: 100 }, 'controlPlaneAvailability'],
    [{ soakEpochsOk: 71 }, 'soakSuccessRate'],
    [{ reconnectionsMs: [60_000] }, 'reconnectWithinBudget'],
    [{ reconnectionsMs: [] }, 'reconnectWithinBudget'],
    [{ unauthenticatedAdmitted: 1 }, 'zeroUnauthenticatedAdmitted'],
    [{ churnRecoveredDuringSoak: false }, 'churnRecoveredDuringSoak'],
    [{ revocationEffectiveDuringSoak: false },
      'revocationEffectiveDuringSoak'],
    [{ controlPlaneAttempts: 0, controlPlaneOk: 0 },
      'controlPlaneAvailability'],
  ];
  for (const [patch, check] of cases) {
    const r = evaluateCanaryCriteria({ ...good, ...patch });
    assert.equal(r.pass, false, JSON.stringify(patch));
    assert.equal(r.checks[check], false, JSON.stringify(patch));
  }
  assert.equal(evaluateCanaryCriteria({}).pass, false);
  assert.equal(evaluateCanaryCriteria().pass, false);
});

test('external thresholds can relax reconnect, never auth', () => {
  const r = evaluateCanaryCriteria(
    { ...good, reconnectionsMs: [30_000] },
    { maxReconnectMs: 60_000 });
  assert.equal(r.pass, true);
  const bad = evaluateCanaryCriteria(
    { ...good, unauthenticatedAdmitted: 1 },
    { maxReconnectMs: 60_000 });
  assert.equal(bad.pass, false);
});
