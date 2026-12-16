// Guarded external-canary drills/gates: execution refuses without the
// full Lucas authorization (hosts/budget/CA), gates fail closed on
// missing metrics, relay-first delivery is the NAT criterion.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validateCanaryAuthorization, evaluateCanaryGates, planDrill }
  from '../scripts/canary-chaos.mjs';

const host = (provider, region, role, port) => ({ provider, region, role,
  healthUrl: `http://127.0.0.1:${port}/healthz` });
const goodAuth = { approvedBy: 'Lucas', runId: 'canary-test', budgetCapUsd: 30,
  caFingerprintSha256: 'a'.repeat(64), deliveryPolicy: 'relay-first',
  hosts: [host('p1', 'r1', 'bootstrap+relay', 9101),
    host('p2', 'r2', 'bootstrap', 9102), host('p3', 'r3', 'bootstrap', 9103)] };

test('authorization: complete pack passes, any missing Lucas decision blocks', () => {
  assert.deepEqual(validateCanaryAuthorization(goodAuth), []);
  for (const broken of [null, {}, { ...goodAuth, approvedBy: 'agent' },
    { ...goodAuth, budgetCapUsd: 0 }, { ...goodAuth, caFingerprintSha256: '' },
    { ...goodAuth, deliveryPolicy: 'direct-first' },
    { ...goodAuth, hosts: goodAuth.hosts.slice(0, 2) },
    { ...goodAuth, hosts: goodAuth.hosts.map((h) => ({ ...h, provider: 'same' })) },
    { ...goodAuth, hosts: goodAuth.hosts.map((h) => ({ ...h, healthUrl: 'http://203.0.113.9/healthz' })) }])
    assert.ok(validateCanaryAuthorization(broken).length > 0);
});

test('drills h24/h48/h72 planned; executable only with authorization', () => {
  for (const name of ['h24-revoke', 'h48-churn', 'h72-killswitch']) {
    assert.equal(planDrill(name, null).executable, false);
    assert.equal(planDrill(name, goodAuth).executable, true);
  }
  assert.throws(() => planDrill('h99-nope', goodAuth));
});

test('gates: full pass, fail-closed on missing/unauthenticated/slow reconnect', () => {
  const good = { controlOk: 720, controlTotal: 720, probeOk: 72, probeTotal: 72,
    relayDelivered: 35, relayAttempted: 35, reconnectMs: 9000,
    unauthenticatedAdmitted: 0, revocationEffective: true, churnRecovered: true };
  assert.equal(evaluateCanaryGates(good).pass, true);
  assert.equal(evaluateCanaryGates({}).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, unauthenticatedAdmitted: 1 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, reconnectMs: 61_000 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, relayDelivered: 30 }).pass, false);
});
