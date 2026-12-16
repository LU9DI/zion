// Guarded external-canary drills/gates: execution refuses without the
// full Lucas authorization (hosts/budget/CA), gates fail closed on
// missing metrics, relay-first delivery is the NAT criterion, H24/H48
// shutdown auto-repair + hash-chained receipts are gated.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validateCanaryAuthorization, evaluateCanaryGates, planDrill,
  makeReceipt, verifyReceiptChain, appendReceipt } from '../scripts/canary-chaos.mjs';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os'; import { join } from 'node:path';
const host = (provider, region, role, port) => ({ name: provider, provider, region, role,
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
    { ...goodAuth, hosts: goodAuth.hosts.map((h) => ({ ...h, healthUrl: 'http://203.0.113.9/healthz' })) },
    { ...goodAuth, hosts: goodAuth.hosts.map((h) => ({ ...h, provider: '<p>' })) },
    { ...goodAuth, runId: '<unique>' }])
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
    unauthenticatedAdmitted: 0, revocationEffective: true, churnRecovered: true,
    h24RepairMs: 30_000, h48RepairMs: 45_000,
    receiptsChainValid: true, receiptsCount: 75 };
  assert.equal(evaluateCanaryGates(good).pass, true);
  assert.equal(evaluateCanaryGates({}).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, unauthenticatedAdmitted: 1 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, reconnectMs: 61_000 }).pass, false);
  // Regression: Lucas criterion is reconnect < 15s, strict boundary;
  // shutdown auto-repair keeps its own <=60s budget (not conflated).
  assert.equal(evaluateCanaryGates({ ...good, reconnectMs: 14_999 }).pass, true);
  assert.equal(evaluateCanaryGates({ ...good, reconnectMs: 15_000 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, h24RepairMs: 60_000, h48RepairMs: 60_000 }).pass, true);
  assert.equal(evaluateCanaryGates({ ...good, relayDelivered: 30 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, h24RepairMs: 61_000 }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, h48RepairMs: undefined }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, receiptsChainValid: false }).pass, false);
  assert.equal(evaluateCanaryGates({ ...good, receiptsCount: 2 }).pass, false);
});

test('receipts: hash chain appends unattended, tamper/gap fails', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'zion-canary-')), 'r.jsonl');
  appendReceipt(path, { runId: 'x', drill: 'h24-revoke', at: 't0' });
  appendReceipt(path, { runId: 'x', drill: 'h48-churn', at: 't1' });
  const rows = readFileSync(path, 'utf8').trim().split('\n')
    .map((l) => JSON.parse(l));
  assert.equal(verifyReceiptChain(rows), true);
  assert.equal(verifyReceiptChain([rows[1]]), false);
  assert.equal(verifyReceiptChain([{ ...rows[0], drill: 'edited' }, rows[1]]), false);
  assert.equal(verifyReceiptChain([]), false);
  assert.ok(makeReceipt(null, { runId: 'x' }).hash.length === 64);
  const nested = makeReceipt(null, { runId: 'x', health: [{ host: 'a', status: 200 }] });
  assert.equal(verifyReceiptChain([nested]), true);
  assert.equal(verifyReceiptChain([{ ...nested,
    health: [{ host: 'a', status: 500 }] }]), false);
});
