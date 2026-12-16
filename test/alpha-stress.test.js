// Alpha stress/prep: Sybil/eclipse shapes on the real PeerBook, NAT
// fallback decisions (never hole punching), availability aggregation,
// 3-host operator-pack preflight, and relay delivery after the
// recipient restarts with a fresh E2E keypair while the sender still
// caches the old advertisement. Loopback/synthetic only
// (docs/alpha-operator-pack.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import { decideDeliveryPath, simulateSybilEclipse,
  summarizeAvailability, validateAlphaOperatorPack }
  from '../src/alpha-stress.js';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

test('fallback: verified direct, NAT to relay, no relay fail-closed', () => {
  assert.equal(decideDeliveryPath({ natClassification: 'inbound-verified',
    directReachable: true, relayAvailable: true }).path, 'direct');
  for (const natClassification of ['outbound-only-relay-required',
    'endpoint-dependent-mapping-relay-required', 'private-observed',
    'probe-failed']) {
    const d = decideDeliveryPath({ natClassification,
      directReachable: false, relayAvailable: true });
    assert.equal(d.path, 'relay-fallback');
    assert.equal(d.holePunchAttempted, false);
    assert.equal(decideDeliveryPath({ natClassification,
      directReachable: false, relayAvailable: false }).path,
      'fail-closed');
  }
  // A claimed direct endpoint behind an unverified NAT classification
  // is never trusted over relay.
  assert.equal(decideDeliveryPath({
    natClassification: 'outbound-only-relay-required',
    directReachable: true, relayAvailable: true }).path, 'relay');
  assert.throws(() => decideDeliveryPath(
    { natClassification: 'hole-punched-maybe' }), TypeError);
});

test('relay-first: relay initial, promotion gated, no silent direct', () => {
  const base = { policy: 'relay-first', relayAvailable: true };
  // Even inbound-verified + reachable starts on relay in the alpha.
  const initial = decideDeliveryPath({ ...base,
    natClassification: 'inbound-verified', directReachable: true });
  assert.equal(initial.path, 'relay');
  assert.equal(initial.stage, 'initial');
  assert.equal(initial.holePunchAttempted, false);
  // Promotion needs authenticated relay session AND operator approval
  // AND verified endpoint; each missing leg keeps relay.
  for (const extra of [{}, { authenticatedViaRelay: true },
    { directPromotionApproved: true },
    { authenticatedViaRelay: true, directPromotionApproved: true,
      natClassification: 'outbound-only-relay-required' }]) {
    assert.equal(decideDeliveryPath({ ...base,
      natClassification: 'inbound-verified', directReachable: true,
      ...extra }).path, 'relay', JSON.stringify(extra));
  }
  const promoted = decideDeliveryPath({ ...base,
    natClassification: 'inbound-verified', directReachable: true,
    authenticatedViaRelay: true, directPromotionApproved: true });
  assert.equal(promoted.path, 'direct');
  assert.equal(promoted.stage, 'promoted');
  // No relay + no promotion: fail closed, never silent direct.
  assert.equal(decideDeliveryPath({ policy: 'relay-first',
    natClassification: 'inbound-verified', directReachable: true,
    relayAvailable: false }).path, 'fail-closed');
  // Default policy unchanged; unknown policy refused.
  assert.equal(decideDeliveryPath({ natClassification: 'inbound-verified',
    directReachable: true, relayAvailable: true }).path, 'direct');
  assert.throws(() => decideDeliveryPath({ policy: 'punch-first' }),
    TypeError);
});

test('sybil/eclipse: caps bound local floods, allowlist bounds all', () => {
  const rows = simulateSybilEclipse({ flood: 200 });
  assert.deepEqual(rows.map(r => r.acceptedSybil), [4, 32, 200, 0]);
  assert.deepEqual(rows.map(r => r.honestRetained), [2, 2, 2, 2]);
  assert.equal(rows[0].rejectedReasons['subnet-cap'], 196);
  assert.equal(rows[1].rejectedReasons['introducer-cap'], 168);
  // Honest limit, asserted so it cannot regress into a claim: caps
  // alone admit a fully distributed Sybil and it fills the dial list.
  assert.equal(rows[2].selectedSybilShare, 1);
  assert.equal(rows[3].rejectedReasons['not-admitted'], 200);
  assert.equal(rows[3].selectedHonest, 2);
  assert.equal(rows[3].sybilBookShare, 0);
});

test('availability: rates, reconnect percentiles, auth accounting', () => {
  const m = summarizeAvailability({ attempts: 23, successes: 23,
    reconnectionsMs: [1000, 1506], authAttempts: 15,
    authSuccesses: 12, authRefusals: 3 });
  assert.equal(m.availability, 1);
  assert.equal(m.reconnectMs.median, 1253);
  assert.equal(m.reconnectMs.p95, 1506);
  assert.equal(m.authUnaccounted, 0);
  assert.throws(() => summarizeAvailability(
    { attempts: 1, successes: 2 }), RangeError);
});

const pack = () => ({
  operatorNodeId: 'a'.repeat(64),
  hosts: [
    { name: 'alpha-a', provider: 'p1', region: 'r1',
      host: '45.33.10.11', port: 47471, role: 'bootstrap' },
    { name: 'alpha-b', provider: 'p2', region: 'r2',
      host: '91.198.5.11', port: 47472, role: 'bootstrap+relay' },
    { name: 'alpha-c', provider: 'p3', region: 'r3',
      host: '185.60.216.11', port: 47473, role: 'bootstrap' },
  ],
  trustSequencePlan: { initial: 1, killSwitch: 2 },
  metricsGate: { minAvailability: 0.99, maxReconnectMs: 60_000,
    requireAuthRefusal: true },
  killSwitch: 'trust-manifest-operator-only',
  deliveryPolicy: 'relay-first',
});

test('operator pack: diverse 3 hosts pass, templates/correlation fail', () => {
  assert.equal(validateAlphaOperatorPack(pack()).ok, true);
  const sameProvider = pack();
  sameProvider.hosts[1].provider = 'p1';
  assert.ok(validateAlphaOperatorPack(sameProvider).problems
    .some(p => p.startsWith('duplicate-provider')));
  const sameSubnet = pack();
  sameSubnet.hosts[2].host = '45.33.10.99';
  assert.ok(validateAlphaOperatorPack(sameSubnet).problems
    .some(p => p.startsWith('duplicate-subnet')));
  const placeholder = pack();
  placeholder.hosts[0].host = '203.0.113.11'; // TEST-NET: not public
  assert.equal(validateAlphaOperatorPack(placeholder).ok, false);
  const noKill = pack();
  noKill.trustSequencePlan = { initial: 2, killSwitch: 2 };
  assert.equal(validateAlphaOperatorPack(noKill).ok, false);
  const directFirst = pack();
  directFirst.deliveryPolicy = 'direct-first';
  assert.ok(validateAlphaOperatorPack(directFirst).problems
    .some(p => p.startsWith('deliveryPolicy-must-be-relay-first')));
  const twoRelays = pack();
  twoRelays.hosts[0].role = 'bootstrap+relay';
  assert.equal(validateAlphaOperatorPack(twoRelays).ok, false);
});

test('relay churn: recipient restart reseals to the fresh E2E key',
  async t => {
    const ann = (identity, port) =>
      createPeerAnnouncement({ identity, host: '127.0.0.1', port });
    const node = (identity, extra = {}) => createBootstrapNode(
      { identity, bookOptions: { allowPrivateAddresses: true },
        ...extra });
    const idR = createNodeIdentity();
    const relay = node(idR, { relayOptions: { serve: true } });
    const addr = await relay.listen();
    t.after(() => relay.close());
    const relayAnn = ann(idR, addr.port);
    const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
    const a = node(idA, { relayOptions: {}, onRelayMessage: () => {} });
    t.after(() => a.close());
    const sessA = await a.registerWithRelay(relayAnn,
      { timeoutMs: 2000 });
    assert.equal(sessA.ok, true);
    t.after(() => sessA.close());

    const inbox1 = [];
    const c1 = node(idC, { relayOptions: {},
      onRelayMessage: m => inbox1.push(m) });
    const sessC1 = await c1.registerWithRelay(relayAnn,
      { timeoutMs: 2000 });
    assert.equal(sessC1.ok, true);
    assert.deepEqual(await sessA.send(idC.nodeId, { type: 'PING' }),
      { ok: true }); // sender now caches c1's E2E advertisement
    sessC1.close(); c1.close();

    // Same identity, fresh process/session keypair. Before the
    // recipient-key-stale refusal this send reported ok and the seal
    // was silently dropped by the new session.
    const inbox2 = [];
    const c2 = node(idC, { relayOptions: {},
      onRelayMessage: m => inbox2.push(m) });
    t.after(() => c2.close());
    const sessC2 = await c2.registerWithRelay(relayAnn,
      { timeoutMs: 2000 });
    assert.equal(sessC2.ok, true);
    t.after(() => sessC2.close());
    assert.deepEqual(await sessA.send(idC.nodeId, { type: 'PING' }),
      { ok: true });
    const start = Date.now();
    while (inbox2.length < 1 && Date.now() - start < 2000) {
      await new Promise(r => setTimeout(r, 10));
    }
    assert.equal(inbox2.length, 1);
    assert.equal(inbox2[0].encrypted, true);
  });
