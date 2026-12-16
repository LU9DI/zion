import test from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_WITNESS_POLICY, resolveWitnessPolicy, WitnessPolicyAuditLog }
  from '../src/witness-policy.js';
import { WITNESS_GOSSIP_PRESETS }
  from '../src/witness-gossip-quorum-experimental.js';

test('default witness policy: 21/12 robust point, opt-in, acknowledgement', () => {
  const { policy, validation, requiresAcknowledgement } = resolveWitnessPolicy();
  assert.deepEqual(policy, DEFAULT_WITNESS_POLICY);
  assert.deepEqual(
    { n: policy.n, k: policy.k, optIn: policy.optIn,
      malicious: policy.maliciousAssumption, fanout: policy.fanout,
      rounds: policy.rounds },
    { ...WITNESS_GOSSIP_PRESETS.experimental21of12 });
  assert.equal(policy.participation, 'opt-in');
  assert.equal(policy.abstainOnOperatorFork, true);
  assert.equal(validation.ok, true);
  assert.equal(validation.guard.neighborhoodRobust, true);
  assert.ok(validation.guard.base.pHonestQuorum > 0.90);
  assert.ok(validation.guard.base.pConflictingQuorums < 0.01);
  // Finite contacts never qualify: the warning must stay visible.
  assert.ok(validation.warnings.includes('finite-contacts-never-qualify'));
  assert.equal(requiresAcknowledgement, true);
});

test('witness policy is reversible/configurable and fails closed', () => {
  const off = resolveWitnessPolicy({ enabled: false });
  assert.equal(off.policy.enabled, false);
  assert.equal(off.validation, null);

  const custom = resolveWitnessPolicy({ n: 31, k: 18 });
  assert.equal(custom.policy.n, 31);
  assert.equal(custom.validation.ok, true);

  // Fragile studied point is allowed only as an explicit override and
  // its guard status is surfaced, not hidden.
  const fragile = resolveWitnessPolicy({ n: 13, k: 8 });
  assert.equal(fragile.validation.guard.neighborhoodRobust, false);

  assert.throws(() => resolveWitnessPolicy({ k: 10 }), /k-not-above-half/);
  assert.throws(() => resolveWitnessPolicy({ maliciousAssumption: 0.5 }),
    /malicious-at-or-above-one-third/);
  assert.throws(() => resolveWitnessPolicy({ bogus: 1 }), /Unknown/);
  assert.throws(() => resolveWitnessPolicy({ participation: 'mandatory' }),
    /Invalid witness policy/);
});

test('witness policy audit log: hash-chained, tamper-evident', () => {
  const log = new WitnessPolicyAuditLog();
  log.record(resolveWitnessPolicy(), { at: 1 });
  log.record(resolveWitnessPolicy({ enabled: false }), { at: 2, actor: 'ops' });
  assert.deepEqual(log.verify(), { ok: true, entries: 2 });
  assert.equal(log.entries[1].prevHash, log.entries[0].hash);
  assert.equal(log.entries[0].policy.k, 12);
  assert.throws(() => log.record(null), /Invalid/);
});
