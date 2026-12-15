import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { classifyNatProbe, validateNatProbeRequest } from '../src/nat-probe.js';

// Gate: docs/PEER_DISCOVERY.md ("NAT probe"). Loopback only
// (allowPrivateAddresses opt-in), so privateObserved must stay true and
// nothing here proves public reachability. Serving is opt-in
// (natProbeOptions); mTLS/relay defaults unchanged.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });
const serving = (identity, extra = {}) => node(identity,
  { natProbeOptions: { cooldownMs: 0, dialbackTimeoutMs: 1500 }, ...extra });

async function deadPort() {
  const probe = new PeerTransport({ identity: createNodeIdentity() });
  const { port } = await probe.listen();
  await probe.close();
  return port;
}

test('dial-back verified: candidate endpoint only after proof, then dialable', async t => {
  const [idA, idB, idC] = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const nodeA = node(idA); // listening, but announces nothing yet
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());

  const observedOnly = await nodeA.probeNat([ann(idB, addrB.port)],
    { timeoutMs: 2000 });
  assert.equal(observedOnly.ok, true);
  assert.equal(observedOnly.classification, 'private-observed');
  assert.equal(observedOnly.candidateEndpoint, null);
  assert.equal(observedOnly.observations[0].observedHost, '127.0.0.1');

  const probed = await nodeA.probeNat([ann(idB, addrB.port)],
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 3000 });
  assert.equal(probed.classification, 'inbound-verified');
  assert.equal(probed.privateObserved, true); // loopback: no public claim
  assert.deepEqual(probed.candidateEndpoint,
    { host: '127.0.0.1', port: addrA.port });
  assert.equal(nodeA.book.size, 0); // probe books/announces nothing

  // Caller decides to announce the proven endpoint; C dials it verified.
  const nodeC = node(idC); t.after(() => nodeC.close());
  const dialed = await nodeC.dialPeer(
    ann(idA, probed.candidateEndpoint.port), { timeoutMs: 2000 });
  assert.equal(dialed.ok, true);
  assert.equal(dialed.reachability, 'direct');
  dialed.socket.destroy();
});

test('dial-back failure classifies outbound-only, never reachable', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA); t.after(() => nodeA.close()); // never listens
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const probed = await nodeA.probeNat([ann(idB, addrB.port)],
    { listenPort: await deadPort(), wantDialback: true, timeoutMs: 3000 });
  assert.equal(probed.ok, true);
  assert.equal(probed.classification, 'outbound-only-relay-required');
  assert.equal(probed.candidateEndpoint, null);
  assert.equal(probed.observations[0].dialback, 'failed');
});

test('default off: bootstrap without natProbeOptions never answers', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA); t.after(() => nodeA.close());
  const nodeB = node(idB); // no natProbeOptions
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const probed = await nodeA.probeNat([ann(idB, addrB.port)],
    { timeoutMs: 400 });
  assert.equal(probed.ok, false);
  assert.equal(probed.classification, 'probe-failed');
  assert.equal(probed.failures[0].reason, 'timeout');
});

test('multi-bootstrap: mapping consistency reported, failures kept', async t => {
  const ids = [createNodeIdentity(), createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(ids[0]); t.after(() => nodeA.close());
  const seeds = [];
  for (const id of ids.slice(1)) {
    const b = serving(id);
    const addr = await b.listen(); t.after(() => b.close());
    seeds.push(ann(id, addr.port));
  }
  seeds.push(ann(createNodeIdentity(), await deadPort())); // dead seed
  const probed = await nodeA.probeNat(seeds, { timeoutMs: 2000 });
  assert.equal(probed.ok, true);
  assert.equal(probed.observations.length, 2);
  assert.equal(probed.failures.length, 1);
  // Distinct source ports per connection on loopback: honestly reported
  // as an inconsistent mapping, not hidden.
  assert.equal(probed.mappingConsistent, false);
});

test('dial-back guards: privileged port and cooldown refused', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA);
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const nodeB = node(idB, { natProbeOptions: { cooldownMs: 60_000,
    dialbackTimeoutMs: 1500 } });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const seed = [ann(idB, addrB.port)];

  const privileged = await nodeA.probeNat(seed,
    { listenPort: 22, wantDialback: true, timeoutMs: 2000 });
  assert.equal(privileged.observations[0].dialback, 'refused-privileged-port');
  assert.equal(privileged.candidateEndpoint, null);

  const first = await nodeA.probeNat(seed,
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 3000 });
  assert.equal(first.classification, 'inbound-verified');
  const second = await nodeA.probeNat(seed,
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 2000 });
  assert.equal(second.observations[0].dialback, 'rate-limited');
  assert.equal(second.candidateEndpoint, null);
});

test('request schema has no client-supplied host; classification honest', () => {
  const base = { type: 'NAT_PROBE_REQUEST', requestId: 'a'.repeat(32),
    listenPort: 4000, wantDialback: true };
  assert.equal(validateNatProbeRequest(base).ok, true);
  // SSRF attempt: aiming the dial-back at a third-party host is not
  // expressible; extra fields are rejected outright.
  assert.equal(validateNatProbeRequest({ ...base, host: '10.0.0.1' }).ok, false);
  assert.equal(validateNatProbeRequest({ ...base, listenPort: null }).ok, false);

  const obs = (host, port, dialback = 'not-requested') =>
    ({ bootstrapNodeId: 'b'.repeat(64), observedHost: host,
      observedPort: port, dialback, listenPort: 4000 });
  assert.equal(classifyNatProbe([]).classification, 'probe-failed');
  assert.equal(classifyNatProbe([obs('203.0.113.9', 5000)]).classification,
    'private-observed'); // TEST-NET is documentation space, not public
  const pub = [obs('8.8.8.8', 5000), obs('8.8.8.8', 5000)];
  assert.equal(classifyNatProbe(pub).classification, 'observed-untested');
  assert.equal(classifyNatProbe(pub).mappingConsistent, true);
  assert.equal(classifyNatProbe([obs('8.8.8.8', 5000), obs('8.8.4.4', 5001)])
    .classification, 'endpoint-dependent-mapping-relay-required');
  assert.equal(classifyNatProbe([obs('8.8.8.8', 5000, 'failed')])
    .classification, 'outbound-only-relay-required');
});

test('announceFromNatProbe: only fresh verified proof announces, join offers it', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA);
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const seed = [ann(idB, addrB.port)];

  // No probe yet, and an observed-only probe, announce nothing.
  assert.equal(nodeA.announceFromNatProbe().reason, 'no-verified-nat-probe');
  await nodeA.probeNat(seed, { timeoutMs: 2000 });
  assert.equal(nodeA.announceFromNatProbe().ok, false);
  assert.equal(nodeA.selfAnnouncement(), null);

  const probed = await nodeA.probeNat(seed,
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 3000 });
  assert.equal(probed.classification, 'inbound-verified');
  assert.equal(nodeA.selfAnnouncement(), null); // probe alone announces nothing

  // Stale proof refused; expiry capped at the freshness window.
  const stale = nodeA.announceFromNatProbe(
    { now: probed.probedAt + 901_000, maxProbeAgeMs: 900_000 });
  assert.equal(stale.reason, 'nat-probe-stale');
  const announced = nodeA.announceFromNatProbe(
    { now: probed.probedAt + 800_000, maxProbeAgeMs: 900_000,
      ttlMs: 3_600_000 });
  assert.equal(announced.ok, true);
  assert.equal(announced.privateCandidate, true); // loopback, not public
  assert.equal(announced.expiresAt, probed.probedAt + 900_000);
  assert.deepEqual(
    { host: announced.announcement.host, port: announced.announcement.port },
    { host: '127.0.0.1', port: addrA.port });

  // Fresh announcement for the join; B books A from the offered frame.
  assert.equal(nodeA.announceFromNatProbe().ok, true);
  const joined = await nodeA.join(seed, { timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(nodeB.book.get(idA.nodeId)?.port, addrA.port);

  // A later failed dial-back withdraws the probe-installed announcement.
  const failed = await nodeA.probeNat(seed,
    { listenPort: await deadPort(), wantDialback: true, timeoutMs: 3000 });
  assert.equal(failed.classification, 'outbound-only-relay-required');
  assert.equal(nodeA.selfAnnouncement(), null);
  assert.equal(nodeA.announceFromNatProbe().reason, 'no-verified-nat-probe');
});

test('announceFromNatProbe: nothing announced without operator private opt-in', async t => {
  // Serving bootstrap allows private (loopback test rig); the probing
  // node does not, so its loopback candidate must never be announced.
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = createBootstrapNode({ identity: idA });
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  // Seed announcement itself is private: probeNat refuses to dial it
  // without the opt-in, so no verified proof can even form.
  const probed = await nodeA.probeNat([ann(idB, addrB.port)],
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 2000 });
  assert.equal(probed.ok, false);
  assert.equal(nodeA.announceFromNatProbe().ok, false);
  assert.equal(nodeA.selfAnnouncement(), null);
});
